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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/yaml"

	"go.ate.dev/substrate/api/ateapi/v1"
	atev1 "go.ate.dev/substrate/api/infra/k8s/ate/v1"
	"go.ate.dev/substrate/internal/ateclient"
	"go.ate.dev/substrate/internal/e2e"
	"go.ate.dev/substrate/internal/localca"
	"go.ate.dev/substrate/internal/portforward"
	"go.ate.dev/substrate/internal/resources"
	"go.ate.dev/substrate/internal/testcert"
)

const (
	installedDNSZone  = "private-dns.test"
	installedDNSCache = "egress_dns_cache"
)

// TestInstalledActorDNSAddressFiltering changes CoreDNS and the egress bootstrap
// only in the dedicated local DNS proof cluster.
func TestInstalledActorDNSAddressFiltering(t *testing.T) {
	cluster := os.Getenv("E2E_PRIVATE_DNS_KIND")
	if cluster == "" {
		t.Skip("requires explicit opt-in to a dedicated dual-stack Kind cluster")
	}
	config := requireDedicatedEgressKind(t, cluster, true)
	ctx := t.Context()
	router := mustRouterClient(t, ctx)
	defer router.Close()

	zone := cluster + "." + installedDNSZone
	type dnsPath struct {
		scheme, control, flip, mixed string
		port                         uint16
	}
	paths := []dnsPath{{scheme: "http", port: 8080}, {scheme: "https", port: 8443}}
	for i := range paths {
		p := &paths[i]
		p.control = p.scheme + "-control." + zone
		p.flip = p.scheme + "-flip." + zone
		p.mixed = p.scheme + "-mixed." + zone
	}
	ca, err := localca.GenerateCA("installed DNS origin", localca.KeyTypeECDSAP256, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	https := paths[1]
	// The Actor validates the DNS names, not the fixture's Pod IP.
	material := testcert.ServerTLSWithCA(t, ca, net.IPv4(10, 0, 0, 1), https.control, https.flip, https.mixed)
	fixture, v4, v6 := deployInstalledDNSFixture(t, config, zone, material)
	for _, p := range paths {
		fixture.setAnswers(t, p.control, netip.Addr{}, v6)
		fixture.setAnswers(t, p.flip, netip.Addr{}, v6)
		fixture.setAnswers(t, p.mixed, v4, v6)
	}
	installedDNSConfig(t, "kube-system", "coredns", "Corefile", func(original string) string {
		// Port-forward uses TCP; the fixture serves DNS on UDP.
		return original + fmt.Sprintf("\n%s:53 {\n    forward . %s {\n        prefer_udp\n    }\n}\n", zone, netip.AddrPortFrom(v4, 1053))
	})
	waitForCoreDNSReload(t, config, paths[0].control, v6)

	template := deployInstalledDNSProbe(t)

	runPath := func(t *testing.T, p dnsPath, control, retireFlip bool) {
		t.Helper()
		admin := installedDNSAdmin(t, config)
		host := p.flip
		if control {
			host = p.control
		}
		ports := []int32{int32(p.port)}
		rule := e2e.EgressAllowHTTP(host, p.mixed)
		if p.scheme == "https" {
			rule = e2e.EgressAllowPassthroughOnPorts(ports, host, p.mixed)
		} else {
			rule.Http.Ports = &ateapi.Ports{Numbers: ports}
		}
		refTemplate := e2e.TemplateRef(template)
		actor := &ateapi.Actor{ActorTemplate: refTemplate}
		space, name, _ := createAndResume(t, t.Context(), "installed-dns", actor, refTemplate.GetAtespace()+"/"+refTemplate.GetName(), "the DNS proof fixture", []*ateapi.EgressRule{rule})
		ref := resources.ActorRef{Atespace: space, Name: name}
		waitForRouteReady(t, "installed DNS probe readiness", func() (*http.Response, error) {
			return router.Get(t.Context(), ref, "/healthz")
		})
		fetch := func(ctx context.Context, host string) (installedDNSFetch, error) {
			port := strconv.Itoa(int(p.port))
			query := url.Values{
				"url":   {p.scheme + "://" + net.JoinHostPort(host, port) + "/"},
				"dial":  {net.JoinHostPort(v4.String(), port)},
				"roots": {"pem"},
				"ca":    {string(material.RootCA)},
			}
			return askInstalledDNSActor(ctx, router, ref, query)
		}
		before := fixture.accepts(t, p.port)
		if !control {
			beforeMixed, err := admin.counter(t.Context(), dnsProofFiltered)
			if err != nil {
				t.Fatal(err)
			}
			mixed, err := fetch(t.Context(), p.mixed)
			if err != nil || !mixed.reached(dnsProofPublicBody, p.scheme) {
				t.Fatalf("mixed A and AAAA answers did not reach IPv6: got %+v, err=%v", mixed, err)
			}
			fixture.waitForAnswers(t, admin, p.mixed, dnsProofFiltered, beforeMixed+1)
			if got := fixture.accepts(t, p.port) - before; got != 0 {
				t.Fatalf("private origin accepted %d connections after the mixed answer", got)
			}
			fixture.retireAnswers(t, admin, p.mixed, v6)
		}
		first, err := fetch(t.Context(), host)
		if err != nil || !first.reached(dnsProofPublicBody, p.scheme) {
			t.Fatalf("initial approved IPv6 origin: got %+v, err=%v", first, err)
		}
		if got := fixture.accepts(t, p.port) - before; got != 0 {
			t.Fatalf("private origin accepted %d connections during the IPv6-only answer", got)
		}

		metric := dnsProofFiltered
		if control {
			metric = "host_address_changed"
		}
		initial, err := admin.counter(t.Context(), metric)
		if err != nil {
			t.Fatal(err)
		}
		fixture.setAnswers(t, host, v4, netip.Addr{})
		fixture.waitForAnswers(t, admin, host, metric, initial+1)
		if control {
			var got installedDNSFetch
			err := wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
				var err error
				got, err = fetch(ctx, host)
				return got.reached(dnsProofPrivateBody, p.scheme), err
			})
			if err != nil || fixture.accepts(t, p.port) == before {
				t.Fatalf("filter-removal control did not reach the private origin: got %+v, err=%v", got, err)
			}
			return
		}

		since := metav1.Now()
		flipped, err := fetch(t.Context(), host)
		if err != nil {
			t.Fatal(err)
		}
		if !flipped.reached(dnsProofPublicBody, p.scheme) {
			if p.scheme == "https" && flipped.TLSHandshake == "closed" {
				assertInstalledDNSPassthroughRefusal(t, since, ref, host)
			} else if p.scheme != "http" || flipped.Status != "403" || !strings.Contains(flipped.Body, "private or denied address") {
				t.Fatalf("want an address denial or the old IPv6 origin after refresh, got %+v", flipped)
			}
		}
		if got := fixture.accepts(t, p.port) - before; got != 0 {
			t.Fatalf("private origin accepted %d connections during the protected refresh", got)
		}

		if retireFlip {
			fixture.retireAnswers(t, admin, host, v6)
		}
	}

	ns := e2e.SystemNamespace()
	restore := installedDNSConfig(t, ns, "atenet-egress", "envoy.yaml", func(raw string) string {
		return removeInstalledPublicDNSFilter(t, raw)
	})
	installedDNSRollout(t, ctx, ns, "atenet-egress")
	for _, p := range paths {
		t.Run(p.scheme+"_without_filter", func(t *testing.T) { runPath(t, p, true, false) })
	}
	restore()
	for i, p := range paths {
		// A failed stage may leave an earlier name advertising a private address.
		// Its refresh must not satisfy the next stage's shared counter check.
		if !t.Run(p.scheme+"_with_installed_filter", func(t *testing.T) { runPath(t, p, false, i+1 < len(paths)) }) {
			return
		}
	}
}

func deployInstalledDNSProbe(t *testing.T) *ateapi.ActorTemplate {
	t.Helper()
	ctx := t.Context()
	clients := e2e.GetClients()
	// CreateNamespace requests deletion without waiting for Kubernetes to finish
	// draining the worker. On failure it keeps the worker logs for diagnosis.
	namespace := e2e.CreateNamespace(t).Name
	workerPackage, class := "go.ate.dev/substrate/cmd/ateworker-gvisor", atev1.SandboxClassGvisor
	if e2e.IsMicroVM() {
		workerPackage, class = "go.ate.dev/substrate/cmd/ateworker-microvm", atev1.SandboxClassMicroVM
	}
	labels := map[string]string{"workload": "installed-dns-" + namespace}
	pool := &atev1.WorkerPool{
		ObjectMeta: metav1.ObjectMeta{Name: "probe", Namespace: namespace, Labels: labels},
		Spec: atev1.WorkerPoolSpec{
			Replicas:       3,
			WorkerImage:    e2e.ResolveFixtureImage(t, workerPackage),
			SandboxClasses: []atev1.WorkerPoolSandboxClass{{Name: class}},
		},
	}
	if _, err := clients.SubstrateK8s.AteV1().WorkerPools(namespace).Create(ctx, pool, metav1.CreateOptions{}); err != nil {
		t.Fatalf("creating installed DNS probe pool: %v", err)
	}
	if _, err := clients.SubstrateAPI.CreateAtespace(ctx, &ateapi.CreateAtespaceRequest{
		Atespace: &ateapi.Atespace{Metadata: &ateapi.ResourceMetadata{Name: networkingAtespace}},
	}); err != nil && status.Code(err) != codes.AlreadyExists {
		t.Fatalf("creating probe atespace: %v", err)
	}
	template := &ateapi.ActorTemplate{
		Metadata:       &ateapi.ResourceMetadata{Atespace: networkingAtespace, Name: "installed-dns-" + namespace},
		WorkerSelector: &ateapi.Selector{MatchLabels: labels},
		Containers: []*ateapi.Container{{
			Name:    "probe",
			Image:   e2e.ResolveFixtureImage(t, "go.ate.dev/substrate/internal/e2e/fixtures/probe"),
			Command: []string{"/ko-app/probe"},
			WakeupProbe: &ateapi.WakeupProbe{
				HttpGet:        &ateapi.HttpGetAction{Path: "/healthz", Port: 80},
				TimeoutSeconds: 60,
			},
		}},
		Resources: &ateapi.ResourceRequirements{
			Limits: resources.CPUMemory(1000, 512<<20),
		},
		SnapshotConfig: &ateapi.SnapshotConfig{
			StorageLocation: e2e.SnapshotLocation(t, "ate-e2e-installed-dns-"+namespace),
			GoldenSnapshotConfig: &ateapi.GoldenSnapshotConfig{
				Mode: ateapi.GoldenSnapshotMode_GOLDEN_SNAPSHOT_MODE_DISABLED,
			},
		},
	}
	if _, err := clients.SubstrateAPI.CreateActorTemplate(ctx, &ateapi.CreateActorTemplateRequest{ActorTemplate: template}); err != nil {
		t.Fatalf("creating installed DNS probe template: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, err := clients.SubstrateAPI.DeleteActorTemplate(ctx, &ateapi.DeleteActorTemplateRequest{ActorTemplate: e2e.TemplateRef(template)})
		if err != nil && status.Code(err) != codes.NotFound {
			t.Errorf("deleting installed DNS probe template: %v", err)
		}
	})
	return template
}

func requireDedicatedEgressKind(t *testing.T, cluster string, dualStack bool) *rest.Config {
	t.Helper()
	if cluster == "" || e2e.KubeContext != "kind-"+cluster || e2e.KubeConfig == "" || e2e.KubeConfig != os.Getenv("KUBECONFIG") || e2e.IsAgentGateway() {
		t.Fatal("requires the same dedicated Envoy Kind kubeconfig in KUBECONFIG and --kube-config")
	}
	config, err := ateclient.LoadKubeConfig(e2e.KubeConfig, e2e.KubeContext)
	if err != nil {
		t.Fatal(err)
	}
	apiURL, err := url.Parse(config.Host)
	if err != nil || apiURL.Scheme != "https" || apiURL.Hostname() != "127.0.0.1" {
		t.Fatalf("refusing a non-loopback Kind API endpoint: %q", config.Host)
	}
	nodes, err := e2e.GetClients().K8s.CoreV1().Nodes().List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes.Items) != 1 || nodes.Items[0].Name != cluster+"-control-plane" {
		t.Fatal("requires a dedicated single-node Kind cluster")
	}
	if dualStack && len(nodes.Items[0].Spec.PodCIDRs) != 2 {
		t.Fatal("requires a dual-stack Kind cluster")
	}
	return config
}

type installedDNSFixture struct {
	client *http.Client
	url    string
}

func deployInstalledDNSFixture(t *testing.T, config *rest.Config, zone string, material testcert.ServerTLS) (installedDNSFixture, netip.Addr, netip.Addr) {
	t.Helper()
	ctx := t.Context()
	client := e2e.GetClients().K8s
	namespace := e2e.CreateNamespace(t).Name
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "dns-origin-tls"},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: material.Certificate, corev1.TLSPrivateKeyKey: material.PrivateKey},
	}
	if _, err := client.CoreV1().Secrets(namespace).Create(ctx, secret, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	server := e2e.DeployServerPod(t, ctx, e2e.ServerPod{
		Name:       "dns-proof",
		Namespace:  namespace,
		ImportPath: "go.ate.dev/substrate/internal/e2e/fixtures/dnsproof",
		Args:       []string{"--zone=" + zone},
		Port:       8090,
		Volumes: []corev1.Volume{{
			Name: "origin-tls",
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{SecretName: secret.Name},
			},
		}},
		VolumeMounts: []corev1.VolumeMount{{Name: "origin-tls", MountPath: "/origin", ReadOnly: true}},
	})
	pod, err := client.CoreV1().Pods(namespace).Get(ctx, server.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var v4, v6 netip.Addr
	for _, podIP := range pod.Status.PodIPs {
		ip, err := netip.ParseAddr(podIP.IP)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case netip.MustParsePrefix("10.0.0.0/8").Contains(ip):
			v4 = ip
		case netip.MustParsePrefix("2001:db8::/32").Contains(ip):
			v6 = ip
		}
	}
	if !v4.IsValid() || !v6.IsValid() {
		t.Fatalf("expected a fixture Pod with 10/8 and 2001:db8 addresses; got %v", pod.Status.PodIPs)
	}
	port, stop, err := portforward.PodPortForward(ctx, config, client, namespace, pod.Name, 8090)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return installedDNSFixture{
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}},
		url:    fmt.Sprintf("http://127.0.0.1:%d", port),
	}, v4, v6
}

func waitForCoreDNSReload(t *testing.T, config *rest.Config, host string, want netip.Addr) {
	t.Helper()
	client := e2e.GetClients().K8s
	pods, err := client.CoreV1().Pods("kube-system").List(t.Context(), metav1.ListOptions{LabelSelector: "k8s-app=kube-dns"})
	if err != nil {
		t.Fatal(err)
	}
	var resolvers []*net.Resolver
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.DeletionTimestamp != nil || !portforward.IsPodReady(pod) {
			continue
		}
		port, stop, err := portforward.PodPortForward(t.Context(), config, client, pod.Namespace, pod.Name, 53)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		resolvers = append(resolvers, &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		}})
	}
	if len(resolvers) == 0 {
		t.Fatal("no ready CoreDNS pods to observe")
	}
	var last string
	err = wait.PollUntilContextTimeout(t.Context(), time.Second, 3*time.Minute, true, func(ctx context.Context) (bool, error) {
		for _, resolver := range resolvers {
			addrs, err := resolver.LookupNetIP(ctx, "ip6", host+".")
			if err != nil || len(addrs) != 1 || addrs[0] != want {
				last = fmt.Sprintf("answers=%v, error=%v", addrs, err)
				return false, nil
			}
		}
		return true, nil
	})
	if err != nil {
		t.Fatalf("not every ready CoreDNS pod served the fixture answer %s for %s: %v (%s)", want, host, err, last)
	}
}

func (f installedDNSFixture) setAnswers(t *testing.T, host string, v4, v6 netip.Addr) {
	t.Helper()
	body, err := json.Marshal(map[string]netip.Addr{"v4": v4, "v6": v6})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, f.url+"/answers/"+host, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("fixture rejected DNS answers for %s: HTTP %d: %s", host, resp.StatusCode, body)
	}
}

func (f installedDNSFixture) accepts(t *testing.T, port uint16) uint64 {
	t.Helper()
	probe := privateDNSProxy{client: f.client}
	got, err := probe.get(t.Context(), f.url+"/accepts/"+strconv.Itoa(int(port)), "")
	if err != nil || got.code != http.StatusOK {
		t.Fatalf("read fixture accept count on %d: %+v, err=%v", port, got, err)
	}
	value, err := strconv.ParseUint(strings.TrimSpace(got.body), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func (f installedDNSFixture) waitForAnswers(t *testing.T, admin privateDNSProxy, host, metric string, minValue uint64) {
	t.Helper()
	var sent bool
	var value uint64
	err := wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
		var err error
		sent, err = f.sentAnswers(ctx, host)
		if err != nil || !sent {
			return false, err
		}
		value, err = admin.counter(ctx, metric)
		return value >= minValue, err
	})
	if err != nil {
		t.Fatalf("installed egress did not process both fresh answers for %s: sent=%t, %s=%d (want >= %d): %v", host, sent, metric, value, minValue, err)
	}
}

func (f installedDNSFixture) sentAnswers(ctx context.Context, host string) (bool, error) {
	probe := privateDNSProxy{client: f.client}
	got, err := probe.get(ctx, f.url+"/answers/"+host, "")
	if err != nil || got.code != http.StatusOK {
		return false, fmt.Errorf("read answers for %s: %+v, err=%v", host, got, err)
	}
	return strconv.ParseBool(got.body)
}

func (f installedDNSFixture) retireAnswers(t *testing.T, admin privateDNSProxy, host string, v6 netip.Addr) {
	t.Helper()
	// Later cases share the cache's counters. Stop this name from contributing
	// drops, then wait for fresh answers and for old lookups to complete.
	f.setAnswers(t, host, netip.Addr{}, v6)
	// An all-filtered answer can leave Envoy on the default 60-second refresh interval.
	err := wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 75*time.Second, true, func(ctx context.Context) (bool, error) {
		sent, err := f.sentAnswers(ctx, host)
		if err != nil || !sent {
			return false, err
		}
		return installedDNSCacheIdle(ctx, admin)
	})
	if err != nil {
		t.Fatalf("waiting for %s to refresh to IPv6 only with no lookups pending: %v", host, err)
	}
}

func installedDNSCacheIdle(ctx context.Context, admin privateDNSProxy) (bool, error) {
	got, err := admin.get(ctx, admin.admin+"/stats?format=json&filter=dns_query_", "")
	if err != nil || got.code != http.StatusOK {
		return false, fmt.Errorf("read installed Envoy resolver stats: %+v, err=%v", got, err)
	}
	var stats struct {
		Stats []struct {
			Name  string `json:"name"`
			Value uint64 `json:"value"`
		} `json:"stats"`
	}
	if err := json.Unmarshal([]byte(got.body), &stats); err != nil {
		return false, err
	}
	prefix := "dns_cache." + admin.cache + ".dns_query_"
	counts := make(map[string]uint64, 3)
	for _, stat := range stats.Stats {
		if metric, ok := strings.CutPrefix(stat.Name, prefix); ok {
			counts[metric] = stat.Value
		}
	}
	attempts, hasAttempts := counts["attempt"]
	successes, hasSuccesses := counts["success"]
	failures, hasFailures := counts["failure"]
	if !hasAttempts || !hasSuccesses || !hasFailures || attempts == 0 {
		return false, fmt.Errorf("missing or unused installed DNS query counters: %v", counts)
	}
	return attempts == successes+failures, nil
}

func installedDNSConfig(t *testing.T, namespace, name, key string, edit func(string) string) func() {
	t.Helper()
	maps := e2e.GetClients().K8s.CoreV1().ConfigMaps(namespace)
	cm, err := maps.Get(t.Context(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	original := cm.Data[key]
	if original == "" {
		t.Fatalf("ConfigMap %s/%s has no %s", namespace, name, key)
	}
	patched := edit(original)
	cm.Data[key] = patched
	if _, err := maps.Update(t.Context(), cm, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("updating proof ConfigMap %s/%s: %v", namespace, name, err)
	}
	restore := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		current, err := maps.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("reading proof ConfigMap %s/%s for restore: %v", namespace, name, err)
		}
		switch current.Data[key] {
		case original:
			return
		case patched:
			current.Data[key] = original
		default:
			t.Fatalf("proof ConfigMap %s/%s changed outside the test; refusing to overwrite %s", namespace, name, key)
		}
		if _, err := maps.Update(ctx, current, metav1.UpdateOptions{}); err != nil {
			t.Fatalf("restoring proof ConfigMap %s/%s: %v", namespace, name, err)
		}
		if name != "coredns" {
			installedDNSRollout(t, ctx, namespace, name)
		}
	}
	t.Cleanup(restore)
	return restore
}

func installedDNSRollout(t *testing.T, parent context.Context, namespace, name string) {
	t.Helper()
	for _, args := range [][]string{{"restart", "deployment/" + name}, {"status", "deployment/" + name, "--timeout=180s"}} {
		ctx, cancel := context.WithTimeout(parent, 3*time.Minute+5*time.Second)
		argv := append([]string{"--kubeconfig", e2e.KubeConfig, "--context", e2e.KubeContext, "-n", namespace, "rollout"}, args...)
		out, err := exec.CommandContext(ctx, "kubectl", argv...).CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("kubectl %v: %v\n%s", argv, err, out)
		}
	}
}

func removeInstalledPublicDNSFilter(t *testing.T, raw string) string {
	t.Helper()
	hashLine, _, _ := strings.Cut(raw, "\n")
	if !strings.HasPrefix(hashLine, "# ate-egress-deny-sha256: ") {
		t.Fatal("the installed bootstrap does not identify its operator deny list")
	}
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(raw), &bootstrap); err != nil {
		t.Fatal(err)
	}
	removed := 0
	var visit func(any)
	visit = func(value any) {
		switch value := value.(type) {
		case map[string]any:
			if cache, ok := value["dns_cache_config"].(map[string]any); ok && cache["name"] == installedDNSCache {
				if _, ok := cache["resolved_address_filter"]; !ok {
					t.Fatal("the installed public DNS cache is already missing a resolved address filter")
				}
				delete(cache, "resolved_address_filter")
				removed++
			}
			for _, child := range value {
				visit(child)
			}
		case []any:
			for _, child := range value {
				visit(child)
			}
		}
	}
	visit(bootstrap)
	if removed != 8 {
		t.Fatalf("removed the resolved address filter from %d public cache references, want 8", removed)
	}
	patched, err := json.Marshal(bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	// Retain the startup marker; this fixture changes the stock filter,
	// not the empty operator deny list selected by the installer.
	return hashLine + "\n" + string(patched)
}

func installedDNSAdmin(t *testing.T, config *rest.Config) privateDNSProxy {
	t.Helper()
	client := e2e.GetClients().K8s
	ns := e2e.SystemNamespace()
	var podName string
	var live []string
	err := wait.PollUntilContextTimeout(t.Context(), 250*time.Millisecond, time.Minute, true, func(ctx context.Context) (bool, error) {
		pods, err := client.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: "app=atenet-egress"})
		if err != nil {
			return false, err
		}
		live = live[:0]
		podName = ""
		for i := range pods.Items {
			pod := &pods.Items[i]
			if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
				continue
			}
			live = append(live, pod.Name)
			if portforward.IsPodReady(pod) {
				podName = pod.Name
			}
		}
		// A Deployment can report rollout complete while a terminating
		// gateway still serves traffic. Start the actor only after the
		// gateway we measure is the only one that can serve it.
		return len(live) == 1 && podName != "", nil
	})
	if err != nil {
		t.Fatalf("waiting for one live and ready installed egress gateway (live pods: %v): %v", live, err)
	}
	t.Logf("reading installed DNS counters from %s", podName)
	port, stop, err := portforward.PodPortForward(t.Context(), config, client, ns, podName, 15000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return privateDNSProxy{
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}},
		admin:  fmt.Sprintf("http://127.0.0.1:%d", port),
		cache:  installedDNSCache,
	}
}

type installedDNSFetch struct {
	Status       string `json:"status"`
	Body         string `json:"body"`
	Error        string `json:"error"`
	TLSHandshake string `json:"tls_handshake"`
}

func (f installedDNSFetch) reached(body, scheme string) bool {
	return f.Status == "200" && f.Body == body && f.Error == "" && (scheme != "https" || f.TLSHandshake == "complete")
}

func askInstalledDNSActor(ctx context.Context, router *e2e.RouterClient, ref resources.ActorRef, query url.Values) (installedDNSFetch, error) {
	var got installedDNSFetch
	resp, err := router.Get(ctx, ref, "/fetch?"+query.Encode())
	if err != nil {
		return got, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, err := io.ReadAll(resp.Body)
		return got, fmt.Errorf("router HTTP %d: %q (read error: %v)", resp.StatusCode, body, err)
	}
	err = json.NewDecoder(resp.Body).Decode(&got)
	return got, err
}

func assertInstalledDNSPassthroughRefusal(t *testing.T, since metav1.Time, ref resources.ActorRef, host string) {
	t.Helper()
	waitForAccessLog(t, t.Context(), since, "installed SNI DNS denial for "+host, func(lines []gatewayAccessLogLine) bool {
		for _, line := range lines {
			if line.container != "envoy" {
				continue
			}
			var entry struct {
				Leg      string `json:"leg"`
				Actor    string `json:"actor"`
				SNI      string `json:"sni"`
				Flags    string `json:"flags"`
				Upstream string `json:"upstream"`
			}
			if json.Unmarshal([]byte(line.text), &entry) == nil && entry.Leg == "passthrough" &&
				entry.Actor == resources.WorkerForActorSPIFFEID(ref).String() && entry.SNI == host && entry.Flags == "UH" &&
				(entry.Upstream == "" || entry.Upstream == "-") {
				return true
			}
		}
		return false
	})
}
