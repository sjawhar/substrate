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

package networking

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"

	"go.ate.dev/substrate/internal/e2e"
)

const (
	dnsProofHost           = "origin.test"
	dnsProofPublicCluster  = "egress_forward_proxy_cleartext"
	dnsProofPrivateCluster = "egress_forward_proxy_cleartext_private"
	dnsProofPublicBody     = "IPv6 origin"
	dnsProofPrivateBody    = "IPv4 private origin"
	dnsProofFiltered       = "dns_address_filter_out"
)

func TestEnvoyEgressDNSAddressFiltering(t *testing.T) {
	if e2e.IsAgentGateway() {
		t.Skip("resolved address filtering is specific to the Envoy dataplane")
	}
	_, dockerErr := exec.LookPath("docker")
	if runtime.GOOS != "linux" || dockerErr != nil {
		if privateDNSDockerRequired() {
			t.Fatalf("CI or REQUIRE_DOCKER=true requires local Linux Docker (OS=%s, docker lookup=%v)", runtime.GOOS, dockerErr)
		}
		t.Skipf("this fixture requires local Linux Docker (OS=%s, docker lookup=%v)", runtime.GOOS, dockerErr)
	}
	image, publicCache, privateCache := privateDNSProductionConfig(t)
	v4, v6 := privateDNSBridge(t)
	port, publicConnections := privateDNSOrigin(t, "tcp6", netip.AddrPortFrom(v6, 0), dnsProofPublicBody)
	_, privateConnections := privateDNSOrigin(t, "tcp4", netip.AddrPortFrom(v4, port), dnsProofPrivateBody)
	authority := net.JoinHostPort(dnsProofHost, fmt.Sprint(port))

	start := func(t *testing.T, cache map[string]any, answers *privateDNSAnswers) (privateDNSProxy, *atomic.Pointer[privateDNSAnswers]) {
		t.Helper()
		resolver, records := startPrivateDNS(t, v4, answers)
		return startPrivateDNSProxy(t, image, cache, resolver, authority), records
	}
	refresh := func(t *testing.T, cache map[string]any, filtered bool) {
		t.Helper()
		before := privateConnections.Load()
		proxy, records := start(t, cache, &privateDNSAnswers{v6: v6})
		proxy.requireOrigin(t, dnsProofPublicBody)
		if got := privateConnections.Load() - before; got != 0 {
			t.Fatalf("private origin accepted %d connections before the DNS change", got)
		}

		metric := "host_address_changed"
		if filtered {
			metric = dnsProofFiltered
		}
		initial, err := proxy.counter(t.Context(), metric)
		if err != nil {
			t.Fatal(err)
		}
		later := &privateDNSAnswers{v4: v4}
		records.Store(later)
		// Seeing a question alone does not prove that Envoy processed its reply.
		// The fresh resolver answers and cache counter must both be observed.
		proxy.waitForAnswers(t, later, metric, initial+1)

		if !filtered {
			// The cache update may reach the worker after the admin counter changes.
			var last privateDNSResponse
			err := wait.PollUntilContextTimeout(t.Context(), 50*time.Millisecond, 5*time.Second, true, func(ctx context.Context) (bool, error) {
				var err error
				last, err = proxy.request(ctx)
				return last == (privateDNSResponse{http.StatusOK, dnsProofPrivateBody}), err
			})
			if err != nil || privateConnections.Load() == before {
				t.Fatalf("filter-removal control did not connect to the private origin after refresh: response=%+v, err=%v", last, err)
			}
			return
		}

		// Envoy can keep the previously resolved IPv6 address when every new address is denied.
		// Either the old origin or an address denial is safe. Neither may dial IPv4.
		got, err := proxy.request(t.Context())
		if err != nil || (got != (privateDNSResponse{http.StatusOK, dnsProofPublicBody}) && !got.addressDenied()) {
			t.Fatalf("want the old IPv6 origin or an address denial after refresh; got %+v, err=%v", got, err)
		}
		if got := privateConnections.Load() - before; got != 0 {
			t.Fatalf("private origin accepted %d connections during the protected refresh", got)
		}
	}

	t.Run("refresh_without_filter_reaches_private_origin", func(t *testing.T) {
		cache := maps.Clone(publicCache)
		delete(cache, "resolved_address_filter")
		refresh(t, cache, false)
	})
	t.Run("mixed_answers_reach_only_ipv6", func(t *testing.T) {
		before := privateConnections.Load()
		mixed := &privateDNSAnswers{v4: v4, v6: v6}
		proxy, _ := start(t, publicCache, mixed)
		proxy.requireOrigin(t, dnsProofPublicBody)
		proxy.waitForAnswers(t, mixed, dnsProofFiltered, 1)
		if got := privateConnections.Load() - before; got != 0 {
			t.Fatalf("private origin accepted %d connections for the mixed answer", got)
		}
	})
	t.Run("refresh_filters_private_only_answer", func(t *testing.T) {
		refresh(t, publicCache, true)
	})
	t.Run("private_cache_without_hard_deny_reaches_private_origin", func(t *testing.T) {
		proxy, _ := start(t, privateCache, &privateDNSAnswers{v4: v4})
		proxy.requireOrigin(t, dnsProofPrivateBody)
	})
	for _, tc := range []struct {
		name  string
		cache map[string]any
	}{
		{"public", publicCache},
		{"private", privateCache},
	} {
		t.Run("hard_deny_"+tc.name, func(t *testing.T) {
			cache := maps.Clone(tc.cache)
			// Model the installed cache with explicit denies for these fixture IPs.
			// The installer tests cover the flag that appends these ranges.
			filter, ok := cache["resolved_address_filter"].(map[string]any)
			if !ok {
				t.Fatal("the production cache has no resolved address filter")
			}
			filter = maps.Clone(filter)
			ranges, ok := filter["ranges"].([]any)
			if !ok {
				t.Fatal("the production resolved address filter has no ranges")
			}
			filter["ranges"] = append(slices.Clone(ranges),
				map[string]any{"address_prefix": v4.String(), "prefix_len": 32},
				map[string]any{"address_prefix": v6.String(), "prefix_len": 128},
			)
			cache["resolved_address_filter"] = filter
			before4, before6 := privateConnections.Load(), publicConnections.Load()
			mixed := &privateDNSAnswers{v4: v4, v6: v6}
			proxy, _ := start(t, cache, mixed)
			got, err := proxy.request(t.Context())
			if err != nil || !got.addressDenied() {
				t.Fatalf("want a DNS address denial for both fixture IPs; got %+v, err=%v", got, err)
			}
			proxy.waitForAnswers(t, mixed, dnsProofFiltered, 2)
			if d4, d6 := privateConnections.Load()-before4, publicConnections.Load()-before6; d4 != 0 || d6 != 0 {
				t.Fatalf("hard-denied origins accepted %d IPv4 and %d IPv6 connections", d4, d6)
			}
		})
	}
}

func privateDNSDockerRequired() bool {
	return os.Getenv("CI") == "true" || os.Getenv("REQUIRE_DOCKER") == "true"
}

func privateDNSProductionConfig(t *testing.T) (image string, public, private map[string]any) {
	t.Helper()
	root, err := e2e.FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "cmd", "dataplane", "envoy", "Dockerfile")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(raw)) {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "FROM" && strings.HasPrefix(fields[1], "envoyproxy/envoy:") {
			image = fields[1]
			break
		}
	}
	if !strings.Contains(image, "@sha256:") {
		t.Fatalf("no pinned stock Envoy image in %s", file)
	}

	file = filepath.Join(root, "manifests", "ate-install", "atenet-egress.yaml")
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	decoder := k8syaml.NewYAMLOrJSONDecoder(f, 4096)
	for {
		var configMap corev1.ConfigMap
		if err := decoder.Decode(&configMap); err != nil {
			t.Fatalf("reading the atenet-egress ConfigMap in %s: %v", file, err)
		}
		if configMap.Kind != "ConfigMap" || configMap.Name != "atenet-egress" {
			continue
		}
		var bootstrap struct {
			StaticResources struct {
				Clusters []struct {
					Name        string `json:"name"`
					ClusterType struct {
						TypedConfig struct {
							DNSCache map[string]any `json:"dns_cache_config"`
						} `json:"typed_config"`
					} `json:"cluster_type"`
				} `json:"clusters"`
			} `json:"static_resources"`
		}
		if err := yaml.Unmarshal([]byte(configMap.Data["envoy.yaml"]), &bootstrap); err != nil {
			t.Fatalf("reading envoy.yaml in %s: %v", file, err)
		}
		for _, cluster := range bootstrap.StaticResources.Clusters {
			switch cluster.Name {
			case dnsProofPublicCluster:
				public = cluster.ClusterType.TypedConfig.DNSCache
			case dnsProofPrivateCluster:
				private = cluster.ClusterType.TypedConfig.DNSCache
			}
		}
		if public == nil || private == nil {
			t.Fatalf("missing public or private cleartext DNS cache in %s", file)
		}
		return image, public, private
	}
}

func privateDNSBridge(t *testing.T) (netip.Addr, netip.Addr) {
	t.Helper()
	nonce := rand.Uint64()
	v4 := netip.AddrFrom4([4]byte{10, byte(nonce >> 16), byte(nonce >> 8), byte(nonce)&0xfc | 1})
	v6 := netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::1", uint16(nonce>>32), uint16(nonce>>48)))
	id := privateDNSDocker(t, "network", "create", "--driver", "bridge", "--internal", "--ipv6",
		"--subnet", netip.PrefixFrom(v4, 30).Masked().String(), "--gateway", v4.String(),
		"--subnet", netip.PrefixFrom(v6, 64).Masked().String(), "--gateway", v6.String(), fmt.Sprintf("private-dns-%016x", nonce))
	t.Cleanup(func() { privateDNSDockerCleanup(t, "network", "rm", id) })
	return v4, v6
}

func privateDNSOrigin(t *testing.T, network string, addr netip.AddrPort, body string) (uint16, *atomic.Int64) {
	t.Helper()
	var listener net.Listener
	err := wait.PollUntilContextTimeout(t.Context(), 50*time.Millisecond, 5*time.Second, true, func(ctx context.Context) (bool, error) {
		var config net.ListenConfig
		var err error
		listener, err = config.Listen(ctx, network, addr.String())
		if errors.Is(err, syscall.EADDRNOTAVAIL) {
			return false, nil // IPv6 duplicate address detection may still be running.
		}
		return err == nil, err
	})
	if err != nil {
		t.Fatalf("bind %s on the local Docker bridge: %v", addr, err)
	}
	var accepted atomic.Int64
	server := &http.Server{
		ReadHeaderTimeout: 3 * time.Second,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				accepted.Add(1)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}),
	}
	server.SetKeepAlivesEnabled(false) // Make post-refresh requests open new upstream connections.
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve %s: %v", addr, err)
		}
	})
	return listener.Addr().(*net.TCPAddr).AddrPort().Port(), &accepted
}

func privateDNSDocker(t *testing.T, args ...string) string {
	t.Helper()
	out, stderr, err := privateDNSDockerCommand(t.Context(), args...)
	if err != nil {
		t.Fatalf("docker %v: %v\n%s\n%s", args, err, out, stderr)
	}
	return strings.TrimSpace(out)
}

func privateDNSDockerCleanup(t *testing.T, args ...string) {
	t.Helper()
	out, stderr, err := privateDNSDockerCommand(context.Background(), args...)
	if err != nil {
		t.Errorf("docker %v: %v\n%s\n%s", args, err, out, stderr)
	}
}

func privateDNSDockerCommand(ctx context.Context, args ...string) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	return string(out), stderr.String(), err
}

type privateDNSProxy struct {
	client    *http.Client
	admin     string
	listener  string
	authority string
	cache     string
}

func startPrivateDNSProxy(t *testing.T, image string, cache map[string]any, resolver netip.AddrPort, authority string) privateDNSProxy {
	t.Helper()
	cacheName, ok := cache["name"].(string)
	if !ok || cacheName == "" {
		t.Fatal("invalid production DNS cache name")
	}
	cacheJSON, err := json.Marshal(cache)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	config := fmt.Sprintf(privateDNSBootstrap, resolver.Addr(), resolver.Port(), authority, cacheJSON, cacheJSON)
	if err := os.WriteFile(filepath.Join(dir, "envoy.yaml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	id := privateDNSDocker(t, "create", "--name", fmt.Sprintf("private-dns-envoy-%016x", rand.Uint64()),
		"--network", "host", "--init", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"--mount", "type=bind,source="+dir+",target=/fixture", "--entrypoint", "envoy", image,
		"-c", "/fixture/envoy.yaml", "--admin-address-path", "/fixture/admin.addr", "--disable-hot-restart", "--concurrency", "1")
	t.Cleanup(func() {
		if t.Failed() {
			out, stderr, err := privateDNSDockerCommand(context.Background(), "logs", "--tail", "80", id)
			t.Logf("Envoy logs (err=%v):\n%s\n%s", err, out, stderr)
		}
		privateDNSDockerCleanup(t, "rm", "-f", id)
	})
	privateDNSDocker(t, "start", id)

	p := privateDNSProxy{
		client:    &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second},
		authority: authority,
		cache:     cacheName,
	}
	err = wait.PollUntilContextTimeout(t.Context(), 50*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
		raw, err := os.ReadFile(filepath.Join(dir, "admin.addr"))
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		admin, err := netip.ParseAddrPort(strings.TrimSpace(string(raw)))
		if err != nil || !admin.Addr().IsLoopback() || admin.Port() == 0 {
			return false, nil
		}
		p.admin = "http://" + admin.String()
		if got, err := p.get(ctx, p.admin+"/ready", ""); err != nil || got.code != http.StatusOK {
			return false, nil
		}
		got, err := p.get(ctx, p.admin+"/listeners", "")
		if err != nil || got.code != http.StatusOK {
			return false, nil
		}
		listener, ok := strings.CutPrefix(strings.TrimSpace(got.body), "egress::")
		addr, err := netip.ParseAddrPort(listener)
		if !ok || err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
			return false, fmt.Errorf("missing loopback egress listener in Envoy admin response %q", got.body)
		}
		p.listener = "http://" + addr.String()
		return true, nil
	})
	if err != nil {
		t.Fatalf("waiting for the isolated Envoy: %v", err)
	}
	return p
}

const privateDNSBootstrap = `
admin:
  address: {socket_address: {address: 127.0.0.1, port_value: 0}}
  allow_paths: [{exact: /ready}, {exact: /listeners}, {prefix: /stats}]
typed_dns_resolver_config:
  name: envoy.network.dns_resolver.cares
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig
    resolvers: [{socket_address: {address: %s, port_value: %d}}]
    dns_resolver_options: {no_default_search_domain: true}
static_resources:
  listeners:
  - name: egress
    address: {socket_address: {address: 127.0.0.1, port_value: 0}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: egress
          local_reply_config:
            body_format:
              text_format_source: {inline_string: "%%RESPONSE_CODE_DETAILS%%"}
          route_config:
            name: origin
            virtual_hosts:
            - name: origin
              domains: [%q]
              routes:
              - match: {prefix: /}
                route: {cluster: origin}
          http_filters:
          - name: envoy.filters.http.dynamic_forward_proxy
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_forward_proxy.v3.FilterConfig
              dns_cache_config: %s
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
  - name: origin
    connect_timeout: 2s
    lb_policy: CLUSTER_PROVIDED
    cluster_type:
      name: envoy.clusters.dynamic_forward_proxy
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig
        allow_insecure_cluster_options: true
        dns_cache_config: %s
`

type privateDNSResponse struct {
	code int
	body string
}

func (r privateDNSResponse) addressDenied() bool {
	return r.code == http.StatusServiceUnavailable && strings.Contains(r.body, "address_denied")
}

func (p privateDNSProxy) request(ctx context.Context) (privateDNSResponse, error) {
	return p.get(ctx, p.listener+"/", p.authority)
}

func (p privateDNSProxy) get(ctx context.Context, url, host string) (privateDNSResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return privateDNSResponse{}, err
	}
	req.Host = host
	resp, err := p.client.Do(req)
	if err != nil {
		return privateDNSResponse{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return privateDNSResponse{resp.StatusCode, string(body)}, err
}

func (p privateDNSProxy) requireOrigin(t *testing.T, body string) {
	t.Helper()
	if got, err := p.request(t.Context()); err != nil || got != (privateDNSResponse{http.StatusOK, body}) {
		t.Fatalf("want %q through Envoy; got %+v, err=%v", body, got, err)
	}
}

func (p privateDNSProxy) counter(ctx context.Context, metric string) (uint64, error) {
	got, err := p.get(ctx, p.admin+"/stats?format=json&filter=dns_cache", "")
	if err != nil {
		return 0, err
	}
	if got.code != http.StatusOK {
		return 0, fmt.Errorf("Envoy stats: HTTP %d: %s", got.code, got.body)
	}
	var stats struct {
		Stats []struct {
			Name  string `json:"name"`
			Value uint64 `json:"value"`
		} `json:"stats"`
	}
	if err := json.Unmarshal([]byte(got.body), &stats); err != nil {
		return 0, err
	}
	name := "dns_cache." + p.cache + "." + metric
	for _, stat := range stats.Stats {
		if stat.Name == name {
			return stat.Value, nil
		}
	}
	return 0, fmt.Errorf("Envoy stats did not include %s", name)
}

func (p privateDNSProxy) waitForAnswers(t *testing.T, answers *privateDNSAnswers, metric string, minValue uint64) {
	t.Helper()
	var value uint64
	err := wait.PollUntilContextTimeout(t.Context(), 50*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
		if !answers.sentA.Load() || !answers.sentAAAA.Load() {
			return false, nil
		}
		var err error
		value, err = p.counter(ctx, metric)
		return value >= minValue, err
	})
	if err != nil {
		t.Fatalf("cache %s did not process the DNS answers: A sent=%t, AAAA sent=%t, %s=%d (want >= %d): %v",
			p.cache, answers.sentA.Load(), answers.sentAAAA.Load(), metric, value, minValue, err)
	}
}

type privateDNSAnswers struct {
	v4, v6          netip.Addr
	sentA, sentAAAA atomic.Bool
}

func startPrivateDNS(t *testing.T, ip netip.Addr, initial *privateDNSAnswers) (netip.AddrPort, *atomic.Pointer[privateDNSAnswers]) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		t.Fatalf("listen for fixture DNS: %v", err)
	}
	var answers atomic.Pointer[privateDNSAnswers]
	answers.Store(initial)
	done := make(chan error, 1)
	go func() { done <- servePrivateDNS(conn, &answers) }()
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("serve fixture DNS: %v", err)
		}
	})
	return conn.LocalAddr().(*net.UDPAddr).AddrPort(), &answers
}

func servePrivateDNS(conn *net.UDPConn, answers *atomic.Pointer[privateDNSAnswers]) error {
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
		response := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID: query.ID, Response: true, Authoritative: true,
				RecursionDesired: query.RecursionDesired, RecursionAvailable: true,
			},
			Questions: query.Questions,
		}
		records := answers.Load()
		var sent *atomic.Bool
		var resource dnsmessage.ResourceBody
		switch {
		case q.Class != dnsmessage.ClassINET || !strings.EqualFold(q.Name.String(), dnsProofHost+"."):
			response.RCode = dnsmessage.RCodeNameError
		case q.Type == dnsmessage.TypeA:
			sent = &records.sentA
			if records.v4.IsValid() {
				resource = &dnsmessage.AResource{A: records.v4.As4()}
			}
		case q.Type == dnsmessage.TypeAAAA:
			sent = &records.sentAAAA
			if records.v6.IsValid() {
				resource = &dnsmessage.AAAAResource{AAAA: records.v6.As16()}
			}
		}
		if resource != nil {
			response.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 1},
				Body:   resource,
			}}
		}
		wire, err := response.Pack()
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
