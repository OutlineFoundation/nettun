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
	"errors"
	"io"

	"golang.getoutline.org/sdk/network"
	"golang.getoutline.org/sdk/network/lwip2transport"

	"nettun"
)

// The Outline SDK's lwIP stack consumes the device's packets and dials through an
// Outline transport; nettun hands it the packets through the Packets shape and
// takes the replies back. This is Outline's current engine on nettun's plumbing.
func buildLwIP(s *Session, config string) (nettun.Transport, error) {
	sd, pl, err := outlineDialers(s, config)
	if err != nil {
		return nil, err
	}
	pp, err := network.NewPacketProxyFromPacketListener(pl)
	if err != nil {
		return nil, err
	}
	dev, err := lwip2transport.ConfigureDevice(sd, pp)
	if err != nil {
		return nil, err
	}
	s.onStarted(func() error {
		go func() {
			buf := make([]byte, 65536)
			for {
				n, err := dev.Read(buf)
				if err != nil {
					if !errors.Is(err, io.EOF) {
						_ = err
					}
					return
				}
				_ = s.Inject(buf[:n])
			}
		}()
		return nil
	})
	s.onCleanup(func() { _ = dev.Close() })
	return nettun.Packets{Send: func(packet []byte) error {
		_, err := dev.Write(packet)
		return err
	}}, nil
}
