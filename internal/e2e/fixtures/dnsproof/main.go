// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Command dnsproof serves DNS answers and counts accepted origin connections.
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type records struct {
	V4              netip.Addr `json:"v4"`
	V6              netip.Addr `json:"v6"`
	sentA, sentAAAA atomic.Bool
}

func main() {
	listen := flag.String("listen", ":8090", "control HTTP listen address")
	zone := flag.String("zone", "", "fixture DNS zone")
	flag.Parse()
	if *zone == "" {
		log.Fatal("--zone is required")
	}
	cert, err := tls.LoadX509KeyPair("/origin/tls.crt", "/origin/tls.key")
	if err != nil {
		log.Fatal(err)
	}
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	var counts [2]atomic.Uint64
	for i, port := range []string{"8080", "8443"} {
		for _, family := range []string{"tcp4", "tcp6"} {
			private := family == "tcp4"
			addr, body := "[::]:"+port, "IPv6 origin"
			if private {
				addr, body = "0.0.0.0:"+port, "IPv4 private origin"
			}
			listener, err := net.Listen(family, addr)
			if err != nil {
				log.Fatal(err)
			}
			if port == "8443" {
				listener = tls.NewListener(listener, tlsConfig)
			}
			server := &http.Server{
				ReadHeaderTimeout: 3 * time.Second,
				ConnState: func(_ net.Conn, state http.ConnState) {
					if private && state == http.StateNew {
						counts[i].Add(1)
					}
				},
				Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = io.WriteString(w, body)
				}),
			}
			server.SetKeepAlivesEnabled(false)
			go func() { log.Fatal(server.Serve(listener)) }()
		}
	}

	var mu sync.RWMutex
	answers := make(map[string]*records)
	lookup := func(name string) *records {
		mu.RLock()
		defer mu.RUnlock()
		return answers[name]
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 1053})
	if err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(serveDNS(udp, lookup)) }()

	control := http.NewServeMux()
	control.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	control.HandleFunc("PUT /answers/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := strings.ToLower(r.PathValue("name"))
		if !strings.HasSuffix(name, "."+*zone) {
			http.Error(w, "name is outside the fixture zone", http.StatusBadRequest)
			return
		}
		next := new(records)
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
		if err := decoder.Decode(next); err != nil || (next.V4.IsValid() && !next.V4.Is4()) || (next.V6.IsValid() && (!next.V6.Is6() || next.V6.Is4In6())) {
			http.Error(w, "expected IPv4 and IPv6 DNS records", http.StatusBadRequest)
			return
		}
		mu.Lock()
		answers[name+"."] = next
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	control.HandleFunc("GET /answers/{name}", func(w http.ResponseWriter, r *http.Request) {
		current := lookup(strings.ToLower(r.PathValue("name")) + ".")
		if current == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, strconv.FormatBool(current.sentA.Load() && current.sentAAAA.Load()))
	})
	control.HandleFunc("GET /accepts/{port}", func(w http.ResponseWriter, r *http.Request) {
		var counter *atomic.Uint64
		switch r.PathValue("port") {
		case "8080":
			counter = &counts[0]
		case "8443":
			counter = &counts[1]
		default:
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(counter.Load())
	})
	log.Fatal((&http.Server{Addr: *listen, Handler: control, ReadHeaderTimeout: 3 * time.Second}).ListenAndServe())
}

func serveDNS(conn *net.UDPConn, lookup func(string) *records) error {
	var buf [4096]byte
	for {
		n, peer, err := conn.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return err
		}
		var query dnsmessage.Message
		if err := query.Unpack(buf[:n]); err != nil || query.Response || len(query.Questions) != 1 {
			continue
		}
		q := query.Questions[0]
		answer := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: query.ID, Response: true, Authoritative: true, RecursionDesired: query.RecursionDesired, RecursionAvailable: true},
			Questions: query.Questions,
		}
		current := lookup(strings.ToLower(q.Name.String()))
		var sent *atomic.Bool
		var body dnsmessage.ResourceBody
		switch {
		case current == nil || q.Class != dnsmessage.ClassINET:
			answer.RCode = dnsmessage.RCodeNameError
		case q.Type == dnsmessage.TypeA:
			sent = &current.sentA
			if current.V4.IsValid() {
				body = &dnsmessage.AResource{A: current.V4.As4()}
			}
		case q.Type == dnsmessage.TypeAAAA:
			sent = &current.sentAAAA
			if current.V6.IsValid() {
				body = &dnsmessage.AAAAResource{AAAA: current.V6.As16()}
			}
		}
		if body != nil {
			answer.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 1}, Body: body}}
		}
		wire, err := answer.Pack()
		if err != nil {
			return err
		}
		if _, err := conn.WriteToUDPAddrPort(wire, peer); err != nil {
			return err
		}
		if sent != nil {
			sent.Store(true)
		}
	}
}
