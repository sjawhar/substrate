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
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/internal/e2e"
	"go.ate.dev/substrate/internal/resources"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
)

func TestActorEgressPrivateAddresses(t *testing.T) {
	if os.Getenv(e2e.AtenetDataplaneEnv) == "agentgateway" {
		t.Skip("private address rules require the Envoy dataplane")
	}
	ctx := t.Context()
	router := mustRouterClient(t, ctx)
	defer router.Close()
	const allow = ateapi.PrivateAddresses_PRIVATE_ADDRESSES_ALLOW

	plain := e2e.DeployServerPod(t, ctx, egressHTTPTarget())
	plainHost := plain.SvcName() + ".cluster.local"
	tlsOrigin := e2e.DeployServerPod(t, ctx, egressHTTPSTarget("private-tls", "private TLS origin"))
	rawOrigin := e2e.DeployServerPod(t, ctx, egressHTTPSTarget("private-raw", "private passthrough origin"))
	effectOrigin := e2e.DeployServerPod(t, ctx, egressHTTPSTarget("private-effect", "private inspected origin"))
	grpcOrigin := e2e.DeployServerPod(t, ctx, e2e.ServiceDNSTLS(grpcEcho))
	wsOrigin, wsAddress, _ := prepareProtocolOrigin(t, ctx, e2e.ServerPod{
		Name: "private-wss", ImportPath: "go.ate.dev/substrate/internal/e2e/fixtures/testserver",
		Args: []string{"websocket", "--echo"}, Port: 80, TargetPort: 8080, TLSPort: 443, HealthPath: "/readyz",
	}, true)
	rawRoot := e2e.ServiceDNSTrustBundle(t, ctx, e2e.GetClients())

	makeRules := func(private ateapi.PrivateAddresses) []*ateapi.EgressRule {
		httpRule := e2e.EgressAllowHTTP(plainHost, tlsOrigin.SvcName()+".cluster.local", rawOrigin.SvcName()+".cluster.local", effectOrigin.SvcName()+".cluster.local", wsOrigin.SvcName()+".cluster.local", grpcOrigin.SvcName()+".cluster.local")
		httpRule.Http.PrivateAddresses = private
		httpsRule := e2e.EgressAllowHTTPS(tlsOrigin.SvcName(), wsOrigin.SvcName()+".cluster.local", grpcOrigin.SvcName())
		httpsRule.Https.PrivateAddresses = private
		effectRule := e2e.EgressAllowHTTPS(effectOrigin.SvcName())
		effectRule.Https.Effects = &ateapi.HttpRuleEffects{ReplaceHeaders: []*ateapi.CredentialHeader{{
			Header:   "Authorization",
			Prefix:   "Bearer ",
			ActorJwt: &ateapi.ActorJwtSource{Audiences: []string{"https://" + effectOrigin.SvcName()}, ExpirationSeconds: 900},
		}}}
		effectRule.Https.PrivateAddresses = private
		rawRule := e2e.EgressAllowPassthroughOnPorts([]int32{443}, rawOrigin.SvcName())
		rawRule.TlsPassthrough.PrivateAddresses = private
		return []*ateapi.EgressRule{httpRule, httpsRule, effectRule, rawRule}
	}
	actor := func(t *testing.T, prefix string, rules []*ateapi.EgressRule) resources.ActorRef {
		t.Helper()
		space, name, _ := createAndResumeActorWithEgress(t, ctx, prefix, egressFixture(), rules...)
		ref := resources.ActorRef{Atespace: space, Name: name}
		waitForActorRoute(t, ctx, router, ref)
		return ref
	}
	fetch := func(t *testing.T, ref resources.ActorRef, url string, input map[string]any, want int) egressFetchResponse {
		t.Helper()
		if input == nil {
			input = make(map[string]any)
		}
		input["url"] = url
		return decodeEgressFetch(t, postEgressWithStatus(t, ctx, router, ref, "/", input, want))
	}
	wantPrivateDenial := func(t *testing.T, got egressFetchResponse) {
		t.Helper()
		if got.StatusCode != http.StatusForbidden || !strings.Contains(got.Body, "private or denied address") {
			t.Fatalf("want the gateway's private address refusal, got %+v", got)
		}
	}
	urls := []string{
		"http://" + plainHost + "/healthz",
		"https://" + tlsOrigin.SvcName() + "/healthz",
		"https://" + effectOrigin.SvcName() + "/echoheaders",
	}
	grpcRequest := grpcEchoRequest{Target: net.JoinHostPort(grpcOrigin.SvcName(), strconv.Itoa(grpcOrigin.TLSPort)), TLS: true}
	const placeholder = "Bearer actor-placeholder"
	effectRequest := func() map[string]any {
		return map[string]any{"headers": map[string]string{"Authorization": placeholder}}
	}

	t.Run("exact allow reaches the origin", func(t *testing.T) {
		ref := actor(t, "private-allow", makeRules(allow))
		fetch(t, ref, urls[0], nil, http.StatusOK)
		dataplane := e2e.CurrentAtenetDataplane()
		before, err := dataplane.ScrapeMetrics(ctx)
		if err != nil {
			t.Fatal(err)
		}
		fetch(t, ref, urls[1], nil, http.StatusOK)
		after, err := dataplane.ScrapeMetrics(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if delta := dataplane.EgressRequestStats(before, after); delta.EgressPolicyAllowed < 1 || delta.MitmExtProcCalls != 0 {
			t.Fatalf("effect-free HTTPS did not use the Rust fast path: %+v", delta)
		}
		effect := fetch(t, ref, urls[2], effectRequest(), http.StatusOK)
		var echo struct{ Headers map[string]string }
		if err := json.Unmarshal([]byte(effect.Body), &echo); err != nil {
			t.Fatal(err)
		}
		value := echo.Headers["Authorization"]
		if !strings.HasPrefix(value, "Bearer ") || value == placeholder || strings.Count(value, ".") != 2 {
			t.Fatal("the inspected origin did not receive a JWT in place of the actor's header")
		}
		got := fetch(t, ref, "https://"+rawOrigin.SvcName()+"/healthz", map[string]any{"rootCA": rawRoot}, http.StatusOK)
		if !got.TLS || got.Body != "private passthrough origin" {
			t.Fatalf("expected an end-to-end TLS echo, got %+v", got)
		}
		assertEgressWebSocket(t, ctx, router, ref, "wss://"+wsAddress+"/ws", true)
		assertEgressGRPCEcho(t, ctx, router, ref, grpcRequest)
	})

	t.Run("exact without opt-in refuses private destinations", func(t *testing.T) {
		ref := actor(t, "private-refuse", makeRules(ateapi.PrivateAddresses_PRIVATE_ADDRESSES_UNSPECIFIED))
		wantPrivateDenial(t, fetch(t, ref, urls[0], nil, http.StatusForbidden))
		wantPrivateDenial(t, fetch(t, ref, urls[1], nil, http.StatusForbidden))
		// Use a non-echoing endpoint so a regression cannot log the replaced header.
		wantPrivateDenial(t, fetch(t, ref, "https://"+effectOrigin.SvcName()+"/healthz", effectRequest(), http.StatusForbidden))
		got := openEgressWebSocket(t, ctx, router, ref, "wss://"+wsAddress+"/ws", http.StatusBadGateway)
		if got.StatusCode != http.StatusForbidden || !strings.Contains(got.HandshakeBody, "private or denied address") || len(got.Messages) != 0 {
			t.Fatalf("expected a refused WebSocket handshake, got %+v", got)
		}
		body := postEgressWithStatus(t, ctx, router, ref, "/grpc", grpcRequest, http.StatusBadGateway)
		var grpcReply grpcEchoResponse
		if err := json.Unmarshal(body, &grpcReply); err != nil {
			t.Fatal(err)
		}
		if grpcReply.Code != "PermissionDenied" || !strings.Contains(grpcReply.Error, "private or denied address") {
			t.Fatalf("expected gRPC PermissionDenied, got %+v", grpcReply)
		}
		since := metav1.Now()
		fetch(t, ref, "https://"+rawOrigin.SvcName()+"/healthz", map[string]any{"rootCA": rawRoot}, http.StatusBadGateway)
		waitForAccessLog(t, ctx, since, "the refused passthrough request", func(lines []gatewayAccessLogLine) bool {
			for _, line := range lines {
				var record struct {
					Leg, SNI, Actor, Flags, Upstream string
				}
				if line.container == "envoy" && json.Unmarshal([]byte(line.text), &record) == nil &&
					record.Leg == "passthrough" && record.SNI == rawOrigin.SvcName() &&
					record.Actor == resources.WorkerForActorSPIFFEID(ref).String() &&
					record.Flags == "UH" && (record.Upstream == "" || record.Upstream == "-") {
					return true
				}
			}
			return false
		})
	})

	t.Run("wildcard and request headers cannot select the private route", func(t *testing.T) {
		ref := actor(t, "private-wildcard", e2e.EgressAllowAll())
		wantPrivateDenial(t, fetch(t, ref, urls[0], map[string]any{
			"headers": map[string]string{"x-ate-egress-cluster": "egress_forward_proxy_cleartext_private", "address_scope": "private"},
		}, http.StatusForbidden))
		wantPrivateDenial(t, fetch(t, ref, "http://"+plain.Address()+"/healthz", nil, http.StatusForbidden))
		pod, err := e2e.GetClients().K8s.CoreV1().Pods(plain.Namespace).Get(ctx, plain.Name, metav1.GetOptions{})
		if err != nil || pod.Status.PodIP == "" {
			t.Fatalf("read the private fixture's pod address: %v", err)
		}
		wantPrivateDenial(t, fetch(t, ref, "http://"+net.JoinHostPort(pod.Status.PodIP, "8080")+"/healthz", nil, http.StatusForbidden))
	})
}

// The shared suite does not roll its gateway. Set ATE_E2E_PRIVATE_DENY_INSTALLER
// to an ate-setup binary only on a dedicated Kind installation.
func TestActorEgressInstalledHardDeny(t *testing.T) {
	installer := os.Getenv("ATE_E2E_PRIVATE_DENY_INSTALLER")
	if installer == "" {
		t.Skip("requires explicit opt-in to a dedicated Kind installation")
	}
	requireDedicatedEgressKind(t, os.Getenv("ATE_E2E_PRIVATE_DENY_KIND"), false)
	ctx := t.Context()
	gateway, err := e2e.GetClients().K8s.AppsV1().Deployments(e2e.SystemNamespace()).Get(ctx, "atenet-egress", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%x", sha256.Sum256(nil)); gateway.Spec.Template.Annotations["ate.dev/egress-denied-address-ranges"] != want {
		t.Fatal("the installed hard-deny test requires a gateway installed with an empty operator deny list")
	}
	plain := e2e.DeployServerPod(t, ctx, egressHTTPTarget())
	host := plain.SvcName() + ".cluster.local"
	space, name, _ := createAndResumeActorWithEgress(t, ctx, "private-hard-deny", egressFixture(),
		e2e.EgressAllowPrivateOrigin(e2e.EgressAllowHTTP(host)))
	ref := resources.ActorRef{Atespace: space, Name: name}
	fetch := func(router *e2e.RouterClient, want int) egressFetchResponse {
		t.Helper()
		// http1 gives the demo a fresh outbound transport for each probe.
		input := map[string]any{"url": "http://" + host + "/healthz", "http1": true}
		return decodeEgressFetch(t, postEgressWithStatus(t, ctx, router, ref, "/", input, want))
	}

	ip, err := netip.ParseAddr(plain.ClusterIP)
	if err != nil {
		t.Fatal(err)
	}
	root, err := e2e.FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	install := func(ranges string) {
		t.Helper()
		cmd := exec.Command(installer, "--kind", "deploy", "atenet",
			"--context="+e2e.KubeContext, "--kubeconfig="+e2e.KubeConfig,
			"--ko-docker-repo="+os.Getenv("KO_DOCKER_REPO"),
			`--credential-provider={"name":"k8s.io"}`, "--docker-build-flags=--network=host",
			"--ingress-allowed-spiffe-ids=spiffe://cluster.local/ns/ate-e2e-router-client/sa/router-client",
			"--rollout-timeout=7m", "--egress-denied-address-ranges="+ranges)
		cmd.Dir = root
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("install gateway with denied ranges %q: %v\n%s", ranges, err, output)
		}
	}
	func() {
		router := mustRouterClient(t, ctx)
		defer router.Close()
		waitForActorRoute(t, ctx, router, ref)
		since := metav1.Now()
		postEgressWithStatus(t, ctx, router, ref, "/hold-egress", map[string]string{
			"url": "http://" + host + "/heartbeat",
		}, http.StatusAccepted)
		authority := plain.Address()
		identity := resources.WorkerForActorSPIFFEID(ref).String()
		waitForAccessLog(t, ctx, since, "an established Envoy HTTP/2 CONNECT from "+identity+" to "+authority,
			func(lines []gatewayAccessLogLine) bool {
				for _, line := range lines {
					if line.container != "envoy" {
						continue
					}
					gotAuthority, _ := accessLogField(line.text, "authority")
					peer, _ := accessLogField(line.text, "peer_san")
					protocol, _ := accessLogField(line.text, "protocol")
					code, _ := accessLogField(line.text, "code")
					if gotAuthority == authority && peer == identity && protocol == "HTTP/2" && code == "200" {
						t.Logf("held stream CONNECT: %s", line.text)
						return true
					}
				}
				return false
			})
		fetch(router, http.StatusOK)
		initial, err := readHeldEgressStream(ctx, router, ref)
		if err != nil {
			t.Fatal(err)
		}
		if err := wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
			status, err := readHeldEgressStream(ctx, router, ref)
			if err != nil {
				return false, err
			}
			if status.Closed || status.Error != "" {
				return false, fmt.Errorf("held stream ended before installation: %+v", status)
			}
			return status.Heartbeats > initial.Heartbeats, nil
		}); err != nil {
			t.Fatalf("confirming the held stream still carries origin heartbeats: %v", err)
		}
	}()
	t.Cleanup(func() { install("") })
	install(netip.PrefixFrom(ip, ip.BitLen()).String())
	// The installer also rolls atenet-router. The actor's held request does
	// not depend on either port-forward or on the ingress request that started it.
	router := mustRouterClient(t, ctx)
	defer router.Close()
	waitForActorRoute(t, ctx, router, ref)
	if err := wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		status, err := readHeldEgressStream(ctx, router, ref)
		if err != nil {
			return false, err
		}
		if status.Closed && status.Heartbeats > 0 {
			t.Logf("held stream closed after %d origin heartbeats: %s", status.Heartbeats, status.Error)
			return true, nil
		}
		if status.Error != "" {
			return false, fmt.Errorf("held stream failed: %+v", status)
		}
		return false, nil
	}); err != nil {
		t.Fatalf("waiting for gateway retirement to close the held stream: %v", err)
	}
	got := fetch(router, http.StatusForbidden)
	if got.StatusCode != http.StatusForbidden || !strings.Contains(got.Body, "private or denied address") {
		t.Fatalf("want the gateway's installed address refusal, got %+v", got)
	}
}

type heldEgressStreamStatus struct {
	Heartbeats int    `json:"heartbeats"`
	Closed     bool   `json:"closed"`
	Error      string `json:"error"`
}

func readHeldEgressStream(ctx context.Context, router *e2e.RouterClient, ref resources.ActorRef) (heldEgressStreamStatus, error) {
	var status heldEgressStreamStatus
	response, err := router.Get(ctx, ref, "/hold-egress")
	if err != nil {
		return status, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return status, fmt.Errorf("getting held stream status: %s", response.Status)
	}
	err = json.NewDecoder(response.Body).Decode(&status)
	return status, err
}
