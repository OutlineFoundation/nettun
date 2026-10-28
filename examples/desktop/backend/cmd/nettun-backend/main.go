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

// nettun-backend: the privileged half of the desktop example. It embeds nettun
// through the Go binding and knows the protocols in the tunnel package. Two modes:
//
//	nettun-backend -run SPEC.json [-exit-after SECONDS]   one session, events on stdout
//	nettun-backend -listen 127.0.0.1:PORT -token TOKEN    JSON lines over TCP for the app
//
// Control protocol (one JSON object per line): the client sends
// {"id":1,"op":"protocols"} | {"id":2,"op":"connect","spec":{...}} |
// {"id":3,"op":"disconnect"} | {"id":4,"op":"status"} | {"id":5,"op":"shutdown"}
// and gets {"id":N,"ok":true,"result":...} or {"id":N,"ok":false,"error":"..."};
// tunnel events arrive as {"event":{...}} whenever they happen, and nettun's log
// lines as {"log":"..."} (an elevated backend has no stderr the app could read).
// The first line must be {"token":"..."}. shutdown disconnects and exits: an
// elevated backend cannot be signalled by the unprivileged app that started it.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"nettun"
	"nettun-desktop/tunnel"
)

func main() {
	run := flag.String("run", "", "spec JSON file (- for stdin): run one session headless")
	exitAfter := flag.Int("exit-after", 0, "with -run: stop after this many seconds")
	listen := flag.String("listen", "", "address for the JSON-lines control socket")
	token := flag.String("token", "", "with -listen: the first line must carry this token")
	logLevel := flag.String("log", "info", "nettun log level")
	flag.Parse()
	switch {
	case *run != "":
		if err := nettun.InitLogging(*logLevel); err != nil {
			fmt.Fprintln(os.Stderr, "logging:", err)
		}
		os.Exit(runHeadless(*run, *exitAfter))
	case *listen != "":
		if *token == "" {
			fmt.Fprintln(os.Stderr, "-listen needs -token")
			os.Exit(2)
		}
		os.Exit(serve(*listen, *token, *logLevel))
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func readSpec(path string) (tunnel.Spec, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return tunnel.Spec{}, err
	}
	return tunnel.ParseSpec(data)
}

func runHeadless(path string, exitAfter int) int {
	spec, err := readSpec(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "spec:", err)
		return 2
	}
	out := bufio.NewWriter(os.Stdout)
	emit := func(prefix string, v any) {
		js, _ := json.Marshal(v)
		fmt.Fprintf(out, "%s: %s\n", prefix, js)
		out.Flush()
	}
	s, err := tunnel.Open(spec, func(e nettun.Event) { emit("event", e) })
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		return 1
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "start:", err)
		return 1
	}
	fmt.Fprintln(out, "started")
	out.Flush()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	if exitAfter > 0 {
		select {
		case <-sig:
		case <-time.After(time.Duration(exitAfter) * time.Second):
		}
	} else {
		<-sig
	}
	if st, err := s.Status(); err == nil {
		emit("status", st)
	}
	if err := s.Stop(); err != nil {
		fmt.Fprintln(os.Stderr, "stop:", err)
	}
	fmt.Fprintln(out, "stopped")
	out.Flush()
	return 0
}

type request struct {
	ID    int             `json:"id"`
	Op    string          `json:"op"`
	Spec  json.RawMessage `json:"spec,omitempty"`
	Token string          `json:"token,omitempty"`
}

type response struct {
	ID     int    `json:"id"`
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

// serve accepts one controller at a time; a session outlives a disconnected
// controller until the next one disconnects it or the process exits.
func serve(addr, token, logLevel string) int {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		return 1
	}
	fmt.Println("listening on", ln.Addr())
	var (
		mu      sync.Mutex
		session *tunnel.Session
		sink    io.Writer // the current controller, for events and logs
	)
	push := func(msg map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		if sink != nil {
			js, _ := json.Marshal(msg)
			fmt.Fprintf(sink, "%s\n", js)
		}
	}
	onEvent := func(e nettun.Event) { push(map[string]any{"event": e}) }
	if err := nettun.InitLoggingSink(logLevel, func(line string) { push(map[string]any{"log": line}) }); err != nil {
		fmt.Fprintln(os.Stderr, "logging:", err)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		mu.Lock()
		if session != nil {
			session.Stop()
			session.Close()
		}
		mu.Unlock()
		os.Exit(0)
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return 1
		}
		handle := func() {
			defer c.Close()
			sc := bufio.NewScanner(c)
			sc.Buffer(make([]byte, 1<<20), 1<<20)
			w := bufio.NewWriter(c)
			reply := func(r response) {
				js, _ := json.Marshal(r)
				w.Write(js)
				w.WriteString("\n")
				w.Flush()
			}
			if !sc.Scan() {
				return
			}
			var hello request
			if json.Unmarshal(sc.Bytes(), &hello) != nil || hello.Token != token {
				reply(response{OK: false, Error: "bad token"})
				return
			}
			mu.Lock()
			sink = &syncWriter{mu: &mu, w: c}
			mu.Unlock()
			reply(response{ID: hello.ID, OK: true, Result: "hello"})
			for sc.Scan() {
				var req request
				if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
					reply(response{OK: false, Error: err.Error()})
					continue
				}
				reply(dispatch(req, &mu, &session, onEvent))
				if req.Op == "shutdown" {
					w.Flush()
					os.Exit(0)
				}
			}
			mu.Lock()
			sink = nil
			mu.Unlock()
		}
		handle()
	}
}

// syncWriter serialises event writes with the request/response writes.
type syncWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) { return s.w.Write(p) }

func dispatch(req request, mu *sync.Mutex, session **tunnel.Session, onEvent func(nettun.Event)) response {
	fail := func(err error) response { return response{ID: req.ID, OK: false, Error: err.Error()} }
	switch req.Op {
	case "protocols":
		return response{ID: req.ID, OK: true, Result: tunnel.Protocols}
	case "connect":
		spec, err := tunnel.ParseSpec(req.Spec)
		if err != nil {
			return fail(err)
		}
		mu.Lock()
		if *session != nil {
			mu.Unlock()
			return fail(fmt.Errorf("a session is running; disconnect first"))
		}
		mu.Unlock()
		s, err := tunnel.Open(spec, onEvent)
		if err != nil {
			return fail(err)
		}
		if err := s.Start(); err != nil {
			s.Close()
			return fail(err)
		}
		mu.Lock()
		*session = s
		mu.Unlock()
		return response{ID: req.ID, OK: true}
	case "disconnect":
		mu.Lock()
		s := *session
		*session = nil
		mu.Unlock()
		if s == nil {
			return response{ID: req.ID, OK: true}
		}
		err := s.Stop()
		s.Close()
		if err != nil {
			return fail(err)
		}
		return response{ID: req.ID, OK: true}
	case "shutdown":
		mu.Lock()
		s := *session
		*session = nil
		mu.Unlock()
		if s != nil {
			_ = s.Stop()
			s.Close()
		}
		return response{ID: req.ID, OK: true}
	case "status":
		mu.Lock()
		s := *session
		mu.Unlock()
		if s == nil {
			return response{ID: req.ID, OK: true, Result: map[string]any{"state": "disconnected"}}
		}
		st, err := s.Status()
		if err != nil {
			return fail(err)
		}
		return response{ID: req.ID, OK: true, Result: st}
	default:
		return fail(fmt.Errorf("unknown op %q", req.Op))
	}
}
