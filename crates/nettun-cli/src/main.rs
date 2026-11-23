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

//! `nettun`: bring up a tunnel from the command line and watch it.

// A command-line tool talks to its terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]
//!
//! The CLI knows one transport, the built-in SOCKS5 client. It exists for the VM
//! test and for manual runs inside a VM; never run it on a machine you need.
//!
//! ```text
//! nettun --socks5 127.0.0.1:1080 --dns 1.1.1.1 --bypass-uid 990
//! ```

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context;
use clap::Parser;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use nettun_core::{
    Event, KillSwitchAllow, LinuxConfig, Routes, SplitConfig, SplitMode, State, Tunnel,
    TunnelConfig, WindowsConfig,
};
use nettun_socks5::Socks5Transport;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
// Every on/off switch of the command line is a bool here; the struct is the
// argument parser's and nothing reads it as state.
#[allow(clippy::struct_excessive_bools)]
struct Args {
    /// Tunnel config as a JSON file (device, routes, dns). Device flags are ignored when given.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// SOCKS5 proxy to send all traffic to. Not needed with `--cleanup` or
    /// `--print-config`.
    #[arg(long, value_name = "HOST:PORT", required_unless_present_any = ["cleanup", "print_config"])]
    socks5: Option<SocketAddr>,

    /// Device name.
    #[arg(long, default_value = "nettun0")]
    interface: String,

    /// Device IPv4 address and prefix.
    #[arg(long, default_value = "10.85.0.2/24")]
    ipv4: Ipv4Net,

    /// Device IPv6 address and prefix. Without it, IPv6 is blackholed when captured.
    #[arg(long)]
    ipv6: Option<Ipv6Net>,

    /// Device MTU.
    #[arg(long, default_value_t = 1500)]
    mtu: u16,

    /// DNS server to install for the device. Repeatable.
    #[arg(long, value_name = "IP")]
    dns: Vec<IpAddr>,

    /// Prefix to keep outside the tunnel. Repeatable.
    #[arg(long, value_name = "CIDR")]
    exclude: Vec<IpNet>,

    /// Prefix to route into the tunnel. Repeatable. Defaults to everything.
    #[arg(long, value_name = "CIDR")]
    include: Vec<IpNet>,

    /// The local network (on-link destinations in the private ranges): `direct`
    /// keeps it on the physical network, `tunnel` captures it.
    #[arg(long, value_name = "direct|tunnel", default_value = "direct")]
    local_network: nettun_core::LocalNetwork,

    /// Linux: user id whose traffic bypasses the tunnel. Run your proxy as that user. Repeatable.
    #[arg(long, value_name = "UID")]
    bypass_uid: Vec<u32>,

    /// Linux: leave strict reverse-path filtering as it is instead of loosening it
    /// for the session.
    #[arg(long)]
    keep_rp_filter: bool,

    /// Fail closed: keep capturing and drop traffic while reconnecting.
    #[arg(long)]
    kill_switch: bool,

    /// Windows: a port the kill switch leaves open, as PROTOCOL:PORT (e.g. tcp:22). Repeatable.
    #[arg(long, value_name = "PROTO:PORT")]
    kill_switch_allow: Vec<KillSwitchAllow>,

    /// Windows: path to wintun.dll. Defaults to the library search order.
    #[arg(long, value_name = "FILE")]
    wintun_dll: Option<String>,

    /// Stop the tunnel and exit after this many seconds (for automated tests).
    #[arg(long, value_name = "SECONDS")]
    exit_after: Option<u64>,

    /// Print the effective JSON config and exit without starting.
    #[arg(long)]
    print_config: bool,

    /// Split by name: this domain (and its subdomains) goes directly, everything else
    /// through the tunnel. Repeatable. Needs --split-upstream; the device gateway is
    /// added to --dns so the names reach nettun.
    #[arg(long, value_name = "DOMAIN", conflicts_with = "split_include")]
    split_exclude: Vec<String>,

    /// Split by name: this domain (and its subdomains) goes through the tunnel,
    /// everything else directly. Repeatable. Needs --split-upstream.
    #[arg(long, value_name = "DOMAIN")]
    split_include: Vec<String>,

    /// Which side the split lists are on: `exclude` (listed names and prefixes go
    /// directly) or `include` (the reverse). Implied by --split-exclude or
    /// --split-include; needed with --split-prefix alone.
    #[arg(long, value_name = "exclude|include", value_parser = parse_split_mode)]
    split_mode: Option<SplitMode>,

    /// Split by address at the relay: flows to this prefix (or address) take the
    /// side --split-mode names, whatever resolved them. Repeatable.
    #[arg(long, value_name = "PREFIX")]
    split_prefix: Vec<String>,

    /// Prefixes for --split-prefix, one per line (`#` comments), for country lists.
    #[arg(long, value_name = "FILE")]
    split_prefix_file: Option<PathBuf>,

    /// Resolver for names going through the tunnel, reached through it (`ip` or
    /// `ip:port`). Repeatable; also the default for --split-direct-upstream.
    #[arg(long, value_name = "IP[:PORT]")]
    split_upstream: Vec<String>,

    /// Resolver for names going directly, reached directly: `ip`, `ip:port` or
    /// `system` (the network's own, read at start). Repeatable.
    #[arg(long, value_name = "IP[:PORT]|system")]
    split_direct_upstream: Vec<String>,

    /// Do not answer Firefox's DNS-over-HTTPS canary domain with NXDOMAIN (by
    /// default nettun does, so a Firefox in its default mode uses the system
    /// resolver and its names reach the split rules).
    #[arg(long)]
    split_keep_firefox_doh: bool,

    /// Remove what a crashed run left for this configuration, then exit. Not while a
    /// tunnel with this configuration runs.
    #[arg(long)]
    cleanup: bool,

    /// Log filter (`RUST_LOG` syntax).
    #[arg(long, default_value = "info")]
    log: String,
}

fn parse_split_mode(s: &str) -> Result<SplitMode, String> {
    match s {
        "exclude" => Ok(SplitMode::Exclude),
        "include" => Ok(SplitMode::Include),
        other => Err(format!("{other:?} is neither \"exclude\" nor \"include\"")),
    }
}

fn build_config(args: &Args) -> anyhow::Result<TunnelConfig> {
    if let Some(path) = &args.config {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        return TunnelConfig::from_json(&text).map_err(Into::into);
    }
    let mut routes = Routes::default();
    if !args.include.is_empty() {
        routes.include.clone_from(&args.include);
    }
    routes.exclude.clone_from(&args.exclude);
    routes.local_network = args.local_network;
    let (listed_mode, domains) = if !args.split_exclude.is_empty() {
        (Some(SplitMode::Exclude), args.split_exclude.clone())
    } else if !args.split_include.is_empty() {
        (Some(SplitMode::Include), args.split_include.clone())
    } else {
        (None, vec![])
    };
    if let (Some(a), Some(b)) = (listed_mode, args.split_mode)
        && a != b
    {
        anyhow::bail!("--split-mode {b:?} contradicts the domain flags ({a:?})");
    }
    let mut prefixes = args.split_prefix.clone();
    if let Some(path) = &args.split_prefix_file {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        prefixes.extend(
            text.lines()
                .map(|l| l.split('#').next().unwrap_or("").trim())
                .filter(|l| !l.is_empty())
                .map(str::to_owned),
        );
    }
    let mode = match (listed_mode, args.split_mode) {
        (Some(m), _) | (None, Some(m)) => m,
        (None, None) if !prefixes.is_empty() => {
            anyhow::bail!("--split-prefix needs --split-mode exclude or include")
        }
        (None, None) => SplitMode::Off,
    };
    let split = SplitConfig {
        mode,
        domains,
        prefixes,
        upstream: args.split_upstream.clone(),
        direct_upstream: args.split_direct_upstream.clone(),
        firefox_canary: !args.split_keep_firefox_doh,
    };
    let mut dns = args.dns.clone();
    if !split.domains.is_empty() {
        // nettun must be the resolver for the names to reach it.
        let gateway = TunnelConfig {
            ipv4: args.ipv4,
            ..Default::default()
        }
        .gateway_addrs()[0];
        if !dns.contains(&gateway) {
            dns.insert(0, gateway);
        }
    }
    let config = TunnelConfig {
        interface_name: args.interface.clone(),
        ipv4: args.ipv4,
        ipv6: args.ipv6,
        mtu: args.mtu,
        dns,
        routes,
        linux: LinuxConfig {
            bypass_uids: args.bypass_uid.clone(),
            loosen_rp_filter: !args.keep_rp_filter,
            ..Default::default()
        },
        windows: WindowsConfig {
            wintun_path: args.wintun_dll.clone(),
            kill_switch_allow: args.kill_switch_allow.clone(),
            ..Default::default()
        },
        kill_switch: args.kill_switch,
        split,
        ..Default::default()
    };
    config.validate()?;
    Ok(config)
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_new(&args.log)?)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        .init();

    let config = build_config(&args)?;
    if args.print_config {
        println!("{}", serde_json::to_string_pretty(&config)?);
        return Ok(());
    }
    if args.cleanup {
        nettun_core::cleanup(&config).context("cleaning up")?;
        eprintln!("cleaned up");
        return Ok(());
    }

    let (tx, rx) = std::sync::mpsc::channel::<Event>();
    let socks5 = args
        .socks5
        .context("--socks5 is required to run a tunnel")?;
    let transport = Socks5Transport::new(socks5, None).into_transport();
    let tunnel = Tunnel::new(
        config,
        transport,
        Arc::new(move |e: Event| {
            let _ = tx.send(e);
        }),
    )?;

    tunnel.start().context("starting tunnel")?;
    eprintln!("tunnel up; press Ctrl-C to stop");

    // Ctrl-C handling on its own thread with its own runtime: the main thread only
    // waits on the event channel, so nothing else would drive the signal future.
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("nettun-signal".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("signal runtime");
                let _ = rt.block_on(tokio::signal::ctrl_c());
                stop.store(true, Ordering::SeqCst);
            })?;
    }

    let deadline = args
        .exit_after
        .map(|secs| std::time::Instant::now() + std::time::Duration::from_secs(secs));
    loop {
        if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            stop.store(true, Ordering::SeqCst);
        }
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(Event::StateChanged { state }) => {
                eprintln!("state: {state:?}");
                if state == State::Disconnected {
                    break;
                }
            }
            Ok(Event::Error { kind, message }) => eprintln!("error ({kind:?}): {message}"),
            Ok(other) => eprintln!("event: {other:?}"),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if stop.load(Ordering::SeqCst) {
            eprintln!(
                "stopping; stats: {}",
                serde_json::to_string(&tunnel.stats())?
            );
            tunnel.stop()?;
            break;
        }
    }
    Ok(())
}
