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
	"net"

	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/x/configurl"

	"nettun"
)

// outlineDialers builds the SDK's dialers for a config string, with every socket
// the SDK opens protected through nettun.
func outlineDialers(s *Session, config string) (transport.StreamDialer, transport.PacketListener, error) {
	providers := configurl.NewDefaultProviders()
	providers.StreamDialers.BaseInstance = &transport.TCPDialer{Dialer: net.Dialer{Control: s.Protect()}}
	providers.PacketDialers.BaseInstance = &transport.UDPDialer{Dialer: net.Dialer{Control: s.Protect()}}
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
