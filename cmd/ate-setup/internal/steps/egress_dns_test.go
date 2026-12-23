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

package steps

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"

	"go.ate.dev/substrate/cmd/ate-setup/internal/config"
	"go.ate.dev/substrate/cmd/ate-setup/internal/kube"
	"go.ate.dev/substrate/cmd/ate-setup/internal/kustomize"
)

// TestEgressDNSCacheSettings requires ALL, dns_min_refresh_rate,
// dns_failure_refresh_rate, and the resolved address filter on every dynamic
// forward proxy DNS cache in the install tree, so a new egress manifest is
// checked the day it is added rather than the day it is installed.
// atenet-egress.yaml says why.
func TestEgressDNSCacheSettings(t *testing.T) {
	for _, path := range manifestPaths(t) {
		caches := dnsCacheConfigs(t, path)
		if len(caches) == 0 {
			continue
		}
		t.Run(filepath.Base(path), func(t *testing.T) {
			requireDNSCacheSettings(t, caches)
		})
	}
}

// TestRenderedOverlaysDNSCacheSettings repeats the check against the output of
// every overlay, because a manifest is not what gets applied: a patch or a
// configMapGenerator can put back a pin that no file in the tree contains.
func TestRenderedOverlaysDNSCacheSettings(t *testing.T) {
	for _, dir := range overlayDirs(t) {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			rendered, err := kustomize.Build(dir)
			if err != nil {
				t.Fatalf("rendering %s: %v", dir, err)
			}
			requireDNSCacheSettings(t, dnsCacheConfigsIn(t, dir, bytes.NewReader(rendered)))
		})
	}
}

// TestEgressManifestsCarryDNSCaches pins the cache count of the envoy egress
// manifest the installer selects, so a walk that quietly stopped matching
// fails here instead of passing TestEgressDNSCacheSettings vacuously.
func TestEgressManifestsCarryDNSCaches(t *testing.T) {
	env := &Env{Cfg: &config.Config{Root: repoRoot(t)}}
	path := env.atenetEgressManifestPath()
	caches := dnsCacheConfigs(t, path)
	counts := make(map[any]int)
	for _, c := range caches {
		counts[c["name"]]++
	}
	if len(counts) != 2 || counts["egress_dns_cache"] != 8 || counts["egress_dns_cache_private"] != 8 {
		t.Errorf("%s has cache references %v; want 8 public and 8 private references", path, counts)
	}
}

func TestEgressDNSCacheInstallDeny(t *testing.T) {
	path := (&Env{Cfg: &config.Config{Root: repoRoot(t)}}).atenetEgressManifestPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	forms := []string{"198.51.100.12/32", "::ffff:198.51.100.12/128", "64:ff9b::198.51.100.12/128"}
	for _, input := range forms {
		t.Run(input, func(t *testing.T) {
			rendered, err := patchEgressDeniedAddressRanges(raw, []netip.Prefix{netip.MustParsePrefix(input)})
			if err != nil {
				t.Fatal(err)
			}
			caches := dnsCacheConfigsIn(t, path, bytes.NewReader(rendered))
			if len(caches) != 16 {
				t.Fatalf("found %d rendered cache references; want 16", len(caches))
			}
			for _, cache := range caches {
				for _, cidr := range forms {
					if !cacheDenies(cache, netip.MustParsePrefix(cidr)) {
						t.Errorf("rendered cache %q does not deny %s", cache["name"], cidr)
					}
				}
			}
		})
	}
}

func TestEgressStartupRejectsStaleMountedBootstrap(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile((&Env{Cfg: &config.Config{Root: root}}).atenetEgressManifestPath())
	if err != nil {
		t.Fatal(err)
	}
	previous, err := patchEgressDeniedAddressRanges(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	next, err := patchEgressDeniedAddressRanges(raw, []netip.Prefix{netip.MustParsePrefix("198.51.100.12/32")})
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := func(manifest []byte) string {
		t.Helper()
		objects, err := kube.DecodeManifestBytes(manifest)
		if err != nil {
			t.Fatal(err)
		}
		for _, obj := range objects {
			if obj.GetKind() == "ConfigMap" && obj.GetName() == "atenet-egress" {
				return obj.Object["data"].(map[string]any)["envoy.yaml"].(string)
			}
		}
		t.Fatal("no Envoy bootstrap ConfigMap")
		return ""
	}
	_, deployments := dataPlaneWorkloads(t, next)
	template := deployments["atenet-egress"].Spec.Template
	wantHash := template.Annotations["ate.dev/egress-denied-address-ranges"]
	envoy := template.Spec.Containers[0]
	if envoy.Name != "envoy" || wantHash == "" {
		t.Fatal("the egress template has no Envoy deny-list hash")
	}
	dir := t.TempDir()
	entrypoint := filepath.Join(dir, "envoy-ready")
	if err := os.WriteFile(entrypoint, []byte("#!/bin/sh\nprintf '%s\\n' \"$2\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, config string
		ready        bool
	}{
		{"cached_old_config", bootstrap(previous), false},
		{"matching_config", bootstrap(next), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := filepath.Join(dir, tc.name)
			if err := os.WriteFile(snapshot, []byte(tc.config), 0o600); err != nil {
				t.Fatal(err)
			}
			mount := filepath.Join(t.TempDir(), "envoy.yaml")
			if err := os.Symlink(snapshot, mount); err != nil {
				t.Fatal(err)
			}
			args := []string{"-c", mount}
			program := entrypoint
			if len(envoy.Command) != 0 {
				program = filepath.Join(root, "cmd/dataplane/envoy", filepath.Base(envoy.Command[0]))
				args = append([]string{entrypoint}, args...)
			}
			cmd := exec.CommandContext(t.Context(), program, args...)
			cmd.Env = append(os.Environ(), "ATE_EGRESS_DENIED_ADDRESS_RANGES_HASH="+wantHash)
			output, err := cmd.CombinedOutput()
			if tc.ready {
				resolved, resolveErr := filepath.EvalSymlinks(snapshot)
				if err != nil || resolveErr != nil || strings.TrimSpace(string(output)) != resolved {
					t.Fatalf("matching bootstrap did not start from the checked snapshot: %q, %v, %v", output, err, resolveErr)
				}
			} else if err == nil || !strings.Contains(string(output), "does not match pod deny list") {
				t.Fatalf("stale bootstrap was not refused before startup: %q, %v", output, err)
			}
		})
	}
}

// TestOverlayDiscoveryCoversTheInstaller keeps the discovery in overlayDirs
// honest: a renamed or unparseable kustomization would drop an overlay from
// the rendered check silently, leaving it to pass over an empty set.
func TestOverlayDiscoveryCoversTheInstaller(t *testing.T) {
	root := repoRoot(t)
	discovered := overlayDirs(t)

	want := []string{
		filepath.Join(root, installDir, "agentgateway-egress"),
		filepath.Join(root, installDir, "agentgateway-router"),
	}
	for _, kind := range []bool{false, true} {
		for _, router := range []string{config.RouterEnvoy, config.RouterAgentgateway} {
			if overlay := SystemOverlay(&config.Config{Kind: kind, Router: router}); overlay != "" {
				want = append(want, filepath.Join(root, overlay))
			}
		}
	}

	for _, dir := range want {
		if !slices.Contains(discovered, dir) {
			t.Errorf("the installer renders %s, but overlay discovery did not find it", dir)
		}
	}
}

func cacheDenies(cache map[string]any, want netip.Prefix) bool {
	filter, _ := cache["resolved_address_filter"].(map[string]any)
	ranges, _ := filter["ranges"].([]any)
	return slices.ContainsFunc(ranges, func(entry any) bool {
		r, _ := entry.(map[string]any)
		p, err := netip.ParsePrefix(fmt.Sprintf("%v/%v", r["address_prefix"], r["prefix_len"]))
		return err == nil && p.Bits() <= want.Bits() && p.Contains(want.Addr())
	})
}

func requireDNSCacheSettings(t *testing.T, caches []map[string]any) {
	t.Helper()
	// A sample of the denied ranges: loopback, link-local, NAT64 well-known
	// prefix forms, and GCE/GKE IPv6 metadata addresses.
	mustDeny := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("64:ff9b::0.0.0.0/104"),
		netip.MustParsePrefix("64:ff9b::127.0.0.0/104"),
		netip.MustParsePrefix("64:ff9b::169.254.0.0/112"),
		netip.MustParsePrefix("fd20:ce::254/128"),
		netip.MustParsePrefix("fd20:ce::252/128"),
	}
	for _, cache := range caches {
		if got := cache["dns_lookup_family"]; got != "ALL" {
			t.Errorf("dns_cache_config %v: dns_lookup_family = %v, want ALL", cache["name"], got)
		}
		if got := cache["dns_min_refresh_rate"]; got != "1s" {
			t.Errorf("dns_cache_config %v: dns_min_refresh_rate = %v, want 1s", cache["name"], got)
		}
		rate, _ := cache["dns_failure_refresh_rate"].(map[string]any)
		if got := rate["base_interval"]; got != "1s" {
			t.Errorf("dns_cache_config %v: dns_failure_refresh_rate.base_interval = %v, want 1s", cache["name"], got)
		}
		if got := rate["max_interval"]; got != "5s" {
			t.Errorf("dns_cache_config %v: dns_failure_refresh_rate.max_interval = %v, want 5s", cache["name"], got)
		}
		var denied []netip.Prefix
		filter, _ := cache["resolved_address_filter"].(map[string]any)
		ranges, _ := filter["ranges"].([]any)
		for _, r := range ranges {
			r, _ := r.(map[string]any)
			raw := fmt.Sprintf("%v/%v", r["address_prefix"], r["prefix_len"])
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				t.Errorf("dns_cache_config %v: invalid resolved_address_filter range %q: %v", cache["name"], raw, err)
				continue
			}
			denied = append(denied, prefix.Masked())
		}
		if filter["invert_match"] == true {
			t.Errorf("dns_cache_config %v: resolved_address_filter is inverted", cache["name"])
		}
		for _, want := range mustDeny {
			want = want.Masked()
			covered := slices.ContainsFunc(denied, func(d netip.Prefix) bool {
				return d.Bits() <= want.Bits() && d.Contains(want.Addr())
			})
			if !covered {
				t.Errorf("dns_cache_config %v: resolved_address_filter does not deny %s", cache["name"], want)
			}
		}
		for _, raw := range []string{
			"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7",
			"::ffff:10.0.0.0/104", "::ffff:172.16.0.0/108", "::ffff:192.168.0.0/112", "::ffff:100.64.0.0/106",
			"64:ff9b::10.0.0.0/104", "64:ff9b::172.16.0.0/108", "64:ff9b::192.168.0.0/112", "64:ff9b::100.64.0.0/106",
		} {
			name := cache["name"]
			if got, want := cacheDenies(cache, netip.MustParsePrefix(raw)), name == "egress_dns_cache"; got != want {
				t.Errorf("dns_cache_config %v: denial of %s = %t, want %t", name, raw, got, want)
			}
		}
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := config.RepoRoot()
	if err != nil {
		t.Fatalf("resolving the repository root: %v", err)
	}
	return root
}

// manifestPaths is every YAML file that ships, not a fixture list, so the
// guard covers the config the install actually applies.
func manifestPaths(t *testing.T) []string {
	t.Helper()
	var paths []string
	walkManifests(t, func(path string) {
		if strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml") {
			paths = append(paths, path)
		}
	})
	return paths
}

// overlayDirs is every buildable kustomization root. Components are skipped:
// they are fragments that only render through the overlay that includes them.
func overlayDirs(t *testing.T) []string {
	t.Helper()
	var dirs []string
	walkManifests(t, func(path string) {
		if filepath.Base(path) != "kustomization.yaml" {
			return
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		var head struct {
			Kind string `json:"kind"`
		}
		if err := yaml.Unmarshal(raw, &head); err != nil {
			t.Fatalf("parsing %s: %v", path, err)
		}
		if head.Kind != "Component" {
			dirs = append(dirs, filepath.Dir(path))
		}
	})
	return dirs
}

func walkManifests(t *testing.T, visit func(path string)) {
	t.Helper()
	root := filepath.Join(repoRoot(t), "manifests")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			visit(path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", root, err)
	}
}

func dnsCacheConfigs(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer f.Close()
	return dnsCacheConfigsIn(t, path, f)
}

func dnsCacheConfigsIn(t *testing.T, name string, r io.Reader) []map[string]any {
	t.Helper()
	var caches []map[string]any
	reader := k8syaml.NewYAMLReader(bufio.NewReader(r))
	for {
		doc, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return caches
		}
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}
		var object struct {
			Kind string            `json:"kind"`
			Data map[string]string `json:"data"`
		}
		if err := yaml.Unmarshal(doc, &object); err != nil {
			t.Fatalf("parsing a document of %s: %v", name, err)
		}
		if object.Kind != "ConfigMap" {
			continue
		}
		for _, value := range object.Data {
			var parsed any
			if err := yaml.Unmarshal([]byte(value), &parsed); err != nil {
				// Not every ConfigMap value is YAML.
				continue
			}
			caches = append(caches, collectDNSCacheConfigs(parsed)...)
		}
	}
}

func collectDNSCacheConfigs(node any) []map[string]any {
	var caches []map[string]any
	switch node := node.(type) {
	case map[string]any:
		for key, value := range node {
			if cache, ok := value.(map[string]any); ok && key == "dns_cache_config" {
				caches = append(caches, cache)
			}
			caches = append(caches, collectDNSCacheConfigs(value)...)
		}
	case []any:
		for _, value := range node {
			caches = append(caches, collectDNSCacheConfigs(value)...)
		}
	}
	return caches
}
