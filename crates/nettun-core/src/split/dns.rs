// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! nettun's resolver on the gateway address, and name resolution over TCP.
//!
//! Queries for names on the non-default path are answered with a synthetic
//! address (A) or with nothing (every other type, so no record can carry the real
//! address around the rule); every other query is forwarded, unchanged, to an
//! upstream resolver of the default path. Forwarding uses TCP: it works through
//! every transport, including SOCKS proxies without UDP, and one code path serves
//! both paths. A failure to forward answers SERVFAIL rather than nothing, so the
//! client retries elsewhere instead of waiting.
//!
//! Over UDP, the queries of one flow are answered as each is ready, not in the
//! order they came: a stub resolver sends the A and AAAA queries of one lookup
//! from one socket, and the second must not wait for the first's exchange. An
//! answer that came back over TCP may be larger than the client takes over UDP;
//! it is then replaced by an empty one with the TC bit, on which the client asks
//! again over TCP.
//!
//! Firefox, in its default DNS-over-HTTPS mode, asks the system resolver for a
//! canary domain before using its own resolver, at startup and on every network
//! change; NXDOMAIN there is the documented way for a network to ask it to use
//! the system resolver instead, so that its names reach the rules. Answered
//! unless `split.firefox_canary` is off; Firefox's explicit modes ignore it.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipstack::{IpStackTcpStream, IpStackUdpStream};
use simple_dns::rdata::RData;
use simple_dns::{CLASS, Name, Packet, PacketFlag, QTYPE, RCODE, ResourceRecord, TYPE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace};

use crate::transport::{Destination, DialContext, StreamDialer};

use super::{Path, Split};

/// TTL of a synthetic answer: short, so a rule change is seen soon, long enough
/// that the stub resolver does not ask for every connection.
const FAKE_TTL: u32 = 60;
/// Bound on one upstream exchange.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest DNS message accepted, UDP or TCP.
const MAX_MESSAGE: usize = 65535;
/// Largest answer sent over UDP when the query carries no EDNS size (RFC 1035).
const PLAIN_UDP_REPLY: usize = 512;
/// Largest answer sent over UDP whatever the query advertises: the size resolvers
/// settled on (DNS flag day 2020), which fits the smallest MTU nettun accepts
/// without fragmenting.
const MAX_UDP_REPLY: usize = 1232;
/// Queries of one UDP flow answered at once; beyond that the flow is not read
/// until one completes, so a client cannot hold more upstream exchanges than this.
const MAX_PENDING: usize = 32;
/// The domain Firefox resolves to decide whether to use DNS over HTTPS; see
/// <https://support.mozilla.org/kb/canary-domain-use-application-dnsnet>.
const FIREFOX_CANARY: &str = "use-application-dns.net";

/// What the resolver needs besides the split state: the transport, to reach the
/// upstream of the tunnel path.
pub(crate) struct Resolver {
    pub split: Arc<Split>,
    pub tunnel: Arc<dyn StreamDialer>,
    pub ctx: Arc<DialContext>,
}

impl Resolver {
    /// Answer one query; `None` when the message is not a query we can parse.
    async fn handle(&self, query: &[u8]) -> Option<Vec<u8>> {
        let packet = Packet::parse(query).ok()?;
        if packet.has_flags(PacketFlag::RESPONSE) {
            return None;
        }
        let question = packet.questions.first()?.clone().into_owned();
        let name = question.qname.to_string();
        if self.split.firefox_canary() && is_firefox_canary(&name) {
            trace!(%name, "firefox canary: NXDOMAIN, so it uses the system resolver");
            return Some(reply_with(packet.id(), &question, |r| {
                *r.rcode_mut() = RCODE::NameError;
            }));
        }
        let path = self.split.path_for(&name);
        if path == self.split.default_path() {
            return match self.forward(path, query).await {
                Ok(reply) => Some(reply),
                Err(e) => {
                    debug!(%name, ?path, error = %e, "upstream resolution failed");
                    Some(reply_with(packet.id(), &question, |r| {
                        *r.rcode_mut() = RCODE::ServerFailure;
                    }))
                }
            };
        }
        // On the other path: a synthetic address, and nothing else that could
        // carry the real one.
        let fake = if question.qtype == QTYPE::TYPE(TYPE::A) {
            let Some(fake) = self.split.fake_for(&name) else {
                debug!(%name, "no synthetic address left");
                return Some(reply_with(packet.id(), &question, |r| {
                    *r.rcode_mut() = RCODE::ServerFailure;
                }));
            };
            trace!(%name, %fake, ?path, "synthetic answer");
            Some(fake)
        } else {
            None
        };
        let reply = reply_with(packet.id(), &question, |r| {
            if let Some(fake) = fake {
                r.answers.push(ResourceRecord::new(
                    question.qname.clone(),
                    CLASS::IN,
                    FAKE_TTL,
                    RData::A(fake.into()),
                ));
            }
        });
        Some(reply)
    }

    /// Send the query, unchanged, to an upstream resolver of `path` over TCP.
    async fn forward(&self, path: Path, query: &[u8]) -> io::Result<Vec<u8>> {
        let mut last = io::Error::other("no upstream resolver configured");
        for &upstream in self.split.upstreams(path) {
            let dialer: &dyn StreamDialer = match path {
                Path::Tunnel => self.tunnel.as_ref(),
                Path::Direct => self.split.direct.as_ref(),
            };
            match tokio::time::timeout(
                UPSTREAM_TIMEOUT,
                exchange(dialer, &self.ctx, upstream, query),
            )
            .await
            {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(e)) => last = e,
                Err(_) => last = io::Error::new(io::ErrorKind::TimedOut, "upstream timed out"),
            }
        }
        Err(last)
    }
}

/// What goes back over UDP for `query`: `reply`, or, when it is larger than the
/// client takes over UDP, an empty answer with the TC bit so that it asks again
/// over TCP.
fn fit_udp(query: &[u8], reply: Vec<u8>) -> Vec<u8> {
    if reply.len() <= PLAIN_UDP_REPLY {
        return reply;
    }
    let Ok(packet) = Packet::parse(query) else {
        return reply;
    };
    let limit = packet.opt().map_or(PLAIN_UDP_REPLY, |opt| {
        usize::from(opt.udp_packet_size).clamp(PLAIN_UDP_REPLY, MAX_UDP_REPLY)
    });
    if reply.len() <= limit {
        return reply;
    }
    let Some(question) = packet.questions.first() else {
        return reply;
    };
    trace!(name = %question.qname, size = reply.len(), limit, "answer too large for udp: truncated");
    reply_with(packet.id(), question, |r| {
        r.set_flags(PacketFlag::TRUNCATION);
    })
}

/// Whether `name` is Firefox's canary domain (case and trailing dot aside).
fn is_firefox_canary(name: &str) -> bool {
    name.trim_end_matches('.')
        .eq_ignore_ascii_case(FIREFOX_CANARY)
}

/// A reply to `question` with the flags a recursive resolver sets, shaped by `fill`.
fn reply_with(
    id: u16,
    question: &simple_dns::Question<'_>,
    fill: impl FnOnce(&mut Packet<'_>),
) -> Vec<u8> {
    let mut reply = Packet::new_reply(id);
    reply.set_flags(PacketFlag::RECURSION_DESIRED | PacketFlag::RECURSION_AVAILABLE);
    reply.questions.push(question.clone());
    fill(&mut reply);
    reply.build_bytes_vec_compressed().unwrap_or_default()
}

/// One TCP DNS exchange with `upstream` through `dialer`: a connection per query.
///
/// Deliberately simple until measured: through a proxy this is a proxy handshake
/// and a TCP handshake per uncached name. If that shows on page loads, cache
/// forwarded answers for their TTL first, then keep connections open and pipeline
/// queries on them (RFC 7766), remapping query ids since clients reuse them.
async fn exchange(
    dialer: &dyn StreamDialer,
    ctx: &DialContext,
    upstream: SocketAddr,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let mut stream = dialer.dial_stream(ctx, Destination::Ip(upstream)).await?;
    let len = u16::try_from(query.len()).map_err(|_| io::Error::other("query too large"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

/// Resolve `host` to one IPv4 address through `dialer` and `upstreams`.
pub(crate) async fn resolve_a(
    dialer: &dyn StreamDialer,
    ctx: &DialContext,
    upstreams: &[SocketAddr],
    host: &str,
) -> io::Result<IpAddr> {
    let name =
        Name::new(host).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut query = Packet::new_query(rand_id());
    query.set_flags(PacketFlag::RECURSION_DESIRED);
    query.questions.push(simple_dns::Question::new(
        name,
        QTYPE::TYPE(TYPE::A),
        simple_dns::QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let bytes = query
        .build_bytes_vec()
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut last = io::Error::other("no upstream resolver configured");
    for &upstream in upstreams {
        match tokio::time::timeout(UPSTREAM_TIMEOUT, exchange(dialer, ctx, upstream, &bytes)).await
        {
            Ok(Ok(reply)) => {
                let packet = Packet::parse(&reply).map_err(|e| io::Error::other(e.to_string()))?;
                if packet.rcode() != RCODE::NoError {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("{host}: {:?}", packet.rcode()),
                    ));
                }
                if let Some(ip) = packet.answers.iter().find_map(|r| match &r.rdata {
                    RData::A(a) => Some(IpAddr::V4(a.address.into())),
                    _ => None,
                }) {
                    return Ok(ip);
                }
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{host}: no address"),
                ));
            }
            Ok(Err(e)) => last = e,
            Err(_) => last = io::Error::new(io::ErrorKind::TimedOut, "upstream timed out"),
        }
    }
    Err(last)
}

/// A query id that is not the previous one; secrecy is the transport's job here,
/// the exchange runs over its own TCP connection.
fn rand_id() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Serve DNS over one UDP flow from the device. Each query is answered when its
/// answer is ready, whatever the order they came in.
pub(crate) async fn serve_udp(
    mut flow: IpStackUdpStream,
    resolver: Arc<Resolver>,
    cancel: CancellationToken,
) {
    let mut buf = vec![0u8; MAX_MESSAGE];
    // Dropped with this function, which aborts whatever is still in flight.
    let mut pending = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            r = flow.read(&mut buf), if pending.len() < MAX_PENDING => {
                let n = match r {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let query = buf[..n].to_vec();
                let resolver = resolver.clone();
                pending.spawn(async move {
                    let reply = resolver.handle(&query).await?;
                    Some(fit_udp(&query, reply))
                });
            }
            Some(done) = pending.join_next() => {
                if let Ok(Some(reply)) = done
                    && flow.write_all(&reply).await.is_err()
                {
                    return;
                }
            }
        }
    }
}

/// Serve DNS over one TCP connection from the device (length-prefixed messages).
pub(crate) async fn serve_tcp(
    mut stream: IpStackTcpStream,
    resolver: Arc<Resolver>,
    cancel: CancellationToken,
) {
    loop {
        let mut len = [0u8; 2];
        let read: io::Result<usize> = tokio::select! {
            () = cancel.cancelled() => return,
            r = stream.read_exact(&mut len) => r,
        };
        if read.is_err() {
            break;
        }
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
        if stream.read_exact(&mut query).await.is_err() {
            break;
        }
        if let Some(reply) = resolver.handle(&query).await {
            let Ok(len) = u16::try_from(reply.len()) else {
                break;
            };
            if stream.write_all(&len.to_be_bytes()).await.is_err()
                || stream.write_all(&reply).await.is_err()
            {
                break;
            }
        }
    }
    let _ = stream.shutdown().await;
}
