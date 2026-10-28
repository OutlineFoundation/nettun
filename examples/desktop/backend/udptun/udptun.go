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

// Package udptun is a deliberately tiny VPN protocol, written to show that any
// code able to move IP packets is a nettun transport: every datagram is one IP
// packet sealed with ChaCha20-Poly1305 under a pre-shared key, an empty packet is
// a keepalive, and the server replies to wherever the last datagram came from.
// There is no replay protection and no key exchange; do not use it for anything
// but a demonstration.
package udptun

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// KeySize is the pre-shared key length; configs give it as 64 hex characters.
const KeySize = chacha20poly1305.KeySize

// Cipher seals and opens datagrams. Nonces are a random 4-byte prefix per Cipher
// and a 64-bit counter, so two sides sharing a key never reuse one.
type Cipher struct {
	aead interface {
		Seal(dst, nonce, plaintext, ad []byte) []byte
		Open(dst, nonce, ciphertext, ad []byte) ([]byte, error)
	}
	prefix [4]byte
	count  uint64
}

// ParseKey decodes a 64-character hex key.
func ParseKey(hexKey string) ([]byte, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil || len(key) != KeySize {
		return nil, fmt.Errorf("udptun: key must be %d hex characters", KeySize*2)
	}
	return key, nil
}

func NewCipher(key []byte) (*Cipher, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	c := &Cipher{aead: aead}
	if _, err := rand.Read(c.prefix[:]); err != nil {
		return nil, err
	}
	return c, nil
}

// Seal produces nonce || ciphertext for one packet (empty for a keepalive).
func (c *Cipher) Seal(packet []byte) []byte {
	c.count++
	out := make([]byte, chacha20poly1305.NonceSize, chacha20poly1305.NonceSize+len(packet)+chacha20poly1305.Overhead)
	copy(out[:4], c.prefix[:])
	binary.BigEndian.PutUint64(out[4:], c.count)
	return c.aead.Seal(out, out[:chacha20poly1305.NonceSize], packet, nil)
}

// Open recovers the packet of a datagram; an empty packet is a keepalive.
func (c *Cipher) Open(datagram []byte) ([]byte, error) {
	if len(datagram) < chacha20poly1305.NonceSize+chacha20poly1305.Overhead {
		return nil, errors.New("udptun: datagram too short")
	}
	return c.aead.Open(nil, datagram[:chacha20poly1305.NonceSize], datagram[chacha20poly1305.NonceSize:], nil)
}
