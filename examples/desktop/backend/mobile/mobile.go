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

// Package mobile is the protocol registry for phones, bound with gomobile: the
// same tunnel package the desktop app uses, driven by the platform's VPN service
// through a device it created. Types are kept to what gomobile carries across
// (strings, ints, errors, interfaces with such methods); documents are JSON, as
// in nettun's C ABI.
//
// One session at a time, which is what a VpnService has. The host hands over the
// device descriptor and implements Protector (VpnService.protect) and Listener
// (nettun's events as JSON).
package mobile

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"nettun"
	"nettun-desktop/tunnel"
)

// Protector keeps a socket out of the tunnel; VpnService.protect on Android.
type Protector interface {
	Protect(fd int) bool
}

// Listener receives nettun's events, one JSON document per call, from a thread
// nettun owns.
type Listener interface {
	OnEvent(json string)
}

var (
	mu      sync.Mutex
	session *tunnel.Session
)

// Protocols lists the registry as JSON: name, summary, shape, config help and an
// example configuration for each protocol.
func Protocols() string {
	data, err := json.Marshal(tunnel.Protocols)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// Start opens the protocol of spec (a JSON tunnel.Spec: protocol, config, tunnel)
// over the device fd and runs it. nettun takes ownership of fd.
func Start(spec string, fd int, protector Protector, listener Listener) error {
	mu.Lock()
	defer mu.Unlock()
	if session != nil {
		return errors.New("a session is already running")
	}
	parsed, err := tunnel.ParseSpec([]byte(spec))
	if err != nil {
		return err
	}
	onEvent := func(e nettun.Event) {
		if listener == nil {
			return
		}
		if data, err := json.Marshal(e); err == nil {
			listener.OnEvent(string(data))
		}
	}
	s, err := tunnel.Open(parsed, onEvent)
	if err != nil {
		return err
	}
	protect := func(fd int) error {
		if protector == nil || protector.Protect(fd) {
			return nil
		}
		return fmt.Errorf("protect(%d) refused by the host", fd)
	}
	if err := s.StartWithFd(fd, protect); err != nil {
		s.Close()
		return err
	}
	session = s
	return nil
}

// Stop ends the session and releases it. A no-op when none runs.
func Stop() error {
	mu.Lock()
	defer mu.Unlock()
	if session == nil {
		return nil
	}
	err := session.Stop()
	session.Close()
	session = nil
	return err
}

// Status is nettun's status document (state and counters), or the disconnected
// state when no session runs.
func Status() string {
	mu.Lock()
	defer mu.Unlock()
	if session == nil {
		return `{"state":"disconnected"}`
	}
	st, err := session.Status()
	if err != nil {
		return `{"state":"disconnected"}`
	}
	data, err := json.Marshal(st)
	if err != nil {
		return `{"state":"disconnected"}`
	}
	return string(data)
}
