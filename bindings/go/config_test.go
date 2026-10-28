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

package nettun

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// Config mirrors nettun's TunnelConfig field for field: the shared fixture
// (crates/nettun-ffi/fixtures/config.json, every field set to a non-default
// value) must survive a round trip through it unchanged.
func TestConfigMirrorsTheFixture(t *testing.T) {
	path := os.Getenv("NETTUN_CONFIG_FIXTURE")
	if path == "" {
		path = "../../crates/nettun-ffi/fixtures/config.json"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("Config lacks a field of the fixture: %v", err)
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var want, got any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("round trip changed the document\n got: %s\nwant: %s", out, raw)
	}
}
