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

package tunnel

import (
	"context"
	"fmt"
	"net"

	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/x/configurl"

	"nettun"
)

// outlineDialers builds the SDK's dialers for a config string, with every socket
// the SDK opens protected through nettun.
func outlineDialers(s *Session, config string) (transport.StreamDialer, transport.PacketListener, error) {
	providers := configurl.NewDefaultProviders()
	// Function dialers rather than the SDK's TCPDialer and UDPDialer: the server's
	// name is resolved at every dial, by a resolver that depends on the session.
	providers.StreamDialers.BaseInstance = transport.FuncStreamDialer(func(ctx context.Context, addr string) (transport.StreamConn, error) {
		conn, err := s.Dialer().DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		tcp, ok := conn.(*net.TCPConn)
		if !ok {
			conn.Close()
			return nil, fmt.Errorf("dial %s: not a tcp connection", addr)
		}
		return tcp, nil
	})
	providers.PacketDialers.BaseInstance = transport.FuncPacketDialer(func(ctx context.Context, addr string) (net.Conn, error) {
		return s.Dialer().DialContext(ctx, "udp", addr)
	})
	providers.PacketListeners.BaseInstance = &transport.UDPListener{ListenConfig: net.ListenConfig{Control: s.Protect()}}
	sd, err := providers.NewStreamDialer(context.Background(), config)
	if err != nil {
		return nil, nil, err
	}
	pl, err := providers.NewPacketListener(context.Background(), config)
	if err != nil {
		return nil, nil, err
	}
	return sd, pl, nil
}

func buildOutline(s *Session, config string) (nettun.Transport, error) {
	sd, pl, err := outlineDialers(s, config)
	if err != nil {
		return nil, err
	}
	return nettun.Dialers{
		DialStream: func(ctx context.Context, addr string) (net.Conn, error) {
			return sd.DialStream(ctx, addr)
		},
		ListenPacket: pl.ListenPacket,
	}, nil
}

func buildSocks5(_ *Session, config string) (nettun.Transport, error) {
	return nettun.Socks5{Address: config}, nil
}
