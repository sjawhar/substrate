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
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"go.ate.dev/substrate/cmd/ate-setup/internal/config"
)

func TestNFSDriverOnlyRegistersDriverWithoutAVolumeClass(t *testing.T) {
	const mode = "nfs-driver-only"
	if err := ValidateCSIDriver(mode); err != nil {
		t.Fatal(err)
	}
	e := &Env{Cfg: &config.Config{Root: repoRoot(t)}}
	drivers, err := csiDriversForDriver(e.Cfg, csiDrivers[mode])
	if err != nil {
		t.Fatal(err)
	}
	if len(drivers) != 1 {
		t.Fatalf("registered drivers = %v, want exactly one", drivers)
	}
	driver := drivers[0]
	if driver.GetMetadata().GetName() != "csi-nfs" || driver.GetDriverName() != "nfs.csi.k8s.io" ||
		driver.GetControllerEndpoint().GetHost() != "csi-nfs-controller.kube-system.svc.cluster.local" ||
		driver.GetControllerEndpoint().GetPort() != 50052 || driver.GetTls().GetServerName() != "csi-nfs-controller.kube-system.svc" {
		t.Errorf("registered driver = %v, want the canonical NFS mTLS endpoint", driver)
	}
	// There is deliberately no Kubernetes or Substrate client in this Env.
	if err := e.RegisterExternalVolumeClasses(t.Context(), mode); err != nil {
		t.Fatalf("RegisterExternalVolumeClasses(%q) = %v, want no registration", mode, err)
	}
	classes, err := externalVolumeClassesForDriver(e.Cfg, csiDrivers["nfs"])
	if err != nil || len(classes) != 1 || classes[0].class.GetMetadata().GetName() != "csi-nfs" ||
		classes[0].class.GetCsi().GetParameters()["server"] != "nfs-server.default.svc.cluster.local" {
		t.Fatalf("bundled NFS classes = %v, %v, want the bundled server's csi-nfs class", classes, err)
	}
}

type watchedProcFS struct {
	fs.FS
	opened bool
}

func (f *watchedProcFS) Open(name string) (fs.File, error) {
	f.opened = true
	return f.FS.Open(name)
}

func TestNFSInstallSelectsTheBundledServerOnlyOnRequest(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		kernelNFS  bool
		wantServer bool
		wantError  bool
	}{
		{name: "driver-only on a runner without nfsd", mode: "nfs-driver-only"},
		{name: "bundled NFS with nfsd", mode: "nfs", kernelNFS: true, wantServer: true},
		{name: "bundled NFS without nfsd", mode: "nfs", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateCSIDriver(tc.mode); err != nil {
				t.Fatal(err)
			}
			filesystems := "nodev\tproc\n"
			if tc.kernelNFS {
				filesystems += "nodev\tnfsd\n"
			}
			proc := &watchedProcFS{FS: fstest.MapFS{"filesystems": {Data: []byte(filesystems)}}}
			ready := appsv1.DeploymentStatus{Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}
			objects := []runtime.Object{
				&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "csi-nfs-controller", Namespace: "kube-system"}, Status: ready},
				&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "csi-nfs-node", Namespace: "kube-system"}},
			}
			if tc.wantServer {
				objects = append(objects, &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "nfs-server", Namespace: "default"}, Status: ready})
			}
			k, dc := fakeDeleteKube(t, objects, nil)
			typed := k.Typed.(*fake.Clientset)
			for _, group := range typed.Resources {
				if group.GroupVersion == "apps/v1" {
					group.APIResources = append(group.APIResources, metav1.APIResource{Name: "daemonsets", Kind: "DaemonSet", Namespaced: true})
				}
			}
			typed.Resources = append(typed.Resources, &metav1.APIResourceList{
				GroupVersion: "storage.k8s.io/v1", APIResources: []metav1.APIResource{{Name: "csidrivers", Kind: "CSIDriver"}},
			})
			var applied []string
			dc.PrependReactor("patch", "*", func(action ktesting.Action) (bool, runtime.Object, error) {
				patch := action.(ktesting.PatchAction)
				applied = append(applied, patch.GetResource().Resource+"/"+patch.GetName())
				return true, &unstructured.Unstructured{}, nil
			})
			e := &Env{Cfg: &config.Config{Root: repoRoot(t), RolloutTimeout: time.Second}, Kube: k}
			err := e.setupCSINFS(t.Context(), csiDrivers[tc.mode].nfsServer, proc)
			if proc.opened != (tc.mode == "nfs") {
				t.Errorf("kernel NFS server preflight opened /proc/filesystems = %t for %s", proc.opened, tc.mode)
			}
			if tc.wantError {
				if err == nil || !strings.Contains(err.Error(), "NFS server support (nfsd) is not active") || len(applied) != 0 {
					t.Fatalf("expected nfsd refusal before writes, got %v with %v", err, applied)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"services/nfs-server", "deployments/nfs-server"} {
				if slices.Contains(applied, id) != tc.wantServer {
					t.Errorf("applied %s = %t, want %t", id, slices.Contains(applied, id), tc.wantServer)
				}
			}
			for _, id := range []string{"services/csi-nfs-controller", "configmaps/csi-nfs-envoy-config", "deployments/csi-nfs-controller", "daemonsets/csi-nfs-node", "csidrivers/nfs.csi.k8s.io"} {
				if !slices.Contains(applied, id) {
					t.Errorf("missing %s in %v", id, applied)
				}
			}
			controller, err := typed.AppsV1().Deployments("kube-system").Get(t.Context(), "csi-nfs-controller", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(controller.Spec.Template.Spec.Volumes, func(vol corev1.Volume) bool {
				return vol.ConfigMap != nil && vol.ConfigMap.Name == "csi-nfs-envoy-config"
			}) {
				t.Error("controller did not mount its mutual TLS proxy configuration")
			}
		})
	}
}
