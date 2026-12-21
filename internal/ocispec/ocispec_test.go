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

package ocispec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	"go.ate.dev/substrate/internal/imagecache"
	"go.ate.dev/substrate/internal/nodepath"
	"go.ate.dev/substrate/internal/proto/ateworkerpb"
	"go.ate.dev/substrate/internal/resources"
	"k8s.io/apimachinery/pkg/util/sets"
)

// mustBuild returns Build(o), or fails.
func mustBuild(t *testing.T, o Options) *specs.Spec {
	t.Helper()
	spec, err := Build(o)
	if err != nil {
		t.Fatalf("Build() = %v", err)
	}
	return spec
}

// mountFor returns the spec's only mount at destination dest, or fails.
func mountFor(t *testing.T, spec *specs.Spec, dest string) specs.Mount {
	t.Helper()
	var found []specs.Mount
	for _, m := range spec.Mounts {
		if m.Destination == dest {
			found = append(found, m)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d mounts at %q, want 1; mounts=%v", len(found), dest, spec.Mounts)
	}
	return found[0]
}

// Build gives both runtimes the same system mounts, including tmpfs at
// /dev/shm and /tmp.
func TestBuild_SystemMounts(t *testing.T) {
	spec := mustBuild(t, Options{Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}}}})
	want := []specs.Mount{
		{Destination: "/proc", Type: "proc", Source: "proc", Options: []string{"nosuid", "noexec", "nodev"}},
		{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		{Destination: "/dev/pts", Type: "devpts", Source: "devpts", Options: []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"}},
		{Destination: "/dev/mqueue", Type: "mqueue", Source: "mqueue", Options: []string{"nosuid", "noexec", "nodev"}},
		{Destination: "/dev/shm", Type: "tmpfs", Source: "shm", Options: []string{"nosuid", "noexec", "nodev", "mode=1777", "size=65536k"}},
		{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: []string{"nosuid", "noexec", "nodev", "ro"}},
		{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", "mode=1777"}},
	}
	if !reflect.DeepEqual(spec.Mounts, want) {
		t.Errorf("Mounts =\n%+v\nwant\n%+v", spec.Mounts, want)
	}
}

// Each volume mount becomes a bind of its host directory, rw or ro by kind.
func TestBuild_VolumeMounts(t *testing.T) {
	const (
		durableDir = "/node/actors/a/durable-dir"
		volumesDir = "/node/actors/a/volumes"
		sysInfoDir = "/node/actors/a/system-info"
		bundle     = "/node/actors/a/bundles/app"
	)
	spec := mustBuild(t, Options{
		ActorDirs: &ateworkerpb.ActorDirs{
			OciBundleDir:              "/node/actors/a/bundles",
			DurableDirVolumeMountsDir: durableDir,
			ExternalVolumeMountsDir:   volumesDir,
			SystemInfoVolumeRootsDir:  sysInfoDir,
		},
		Container: &ateworkerpb.Container{
			Name:          "app",
			ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}},
			DurableDirVolumeMounts: []*ateworkerpb.VolumeMount{
				{Name: "data", MountPath: "/var/data"},
				{Name: "data", MountPath: "/home/counter"},
			},
			SystemInfoVolumeMounts: []*ateworkerpb.VolumeMount{{Name: "sysinfo", MountPath: "/run/ate"}},
			ExternalVolumeMounts:   []*ateworkerpb.VolumeMount{{Name: "csi", MountPath: "/mnt/csi"}},
			ImageVolumeMounts:      []*ateworkerpb.VolumeMount{{Name: "agent", MountPath: "/ate"}},
		},
	})

	for _, tc := range []struct {
		dest       string
		wantSource string
		wantOpts   []string
	}{
		{"/var/data", durableDir + "/data", []string{"bind", "rw", "nodev"}},
		{"/home/counter", durableDir + "/data", []string{"bind", "rw", "nodev"}},
		{"/run/ate", sysInfoDir + "/sysinfo", []string{"bind", "ro", "nodev"}},
		{"/mnt/csi", volumesDir + "/csi", []string{"bind", "rw", "nodev"}},
		{"/ate", imagecache.ImageVolumeMountPath(bundle, "agent"), []string{"bind", "ro", "nodev"}},
	} {
		m := mountFor(t, spec, tc.dest)
		if m.Type != "bind" {
			t.Errorf("%s type = %q, want bind", tc.dest, m.Type)
		}
		if m.Source != tc.wantSource {
			t.Errorf("%s source = %q, want %q", tc.dest, m.Source, tc.wantSource)
		}
		if !slices.Equal(m.Options, tc.wantOpts) {
			t.Errorf("%s options = %v, want %v", tc.dest, m.Options, tc.wantOpts)
		}
	}
}

// A volume at a system mount path replaces that mount in place.
func TestBuild_VolumeReplacesSystemMount(t *testing.T) {
	const durableDir = "/node/actors/a/durable-dir"
	for _, dest := range []string{"/dev/mqueue", "/dev/shm", "/tmp"} {
		t.Run(dest, func(t *testing.T) {
			spec := mustBuild(t, Options{
				ActorDirs: &ateworkerpb.ActorDirs{DurableDirVolumeMountsDir: durableDir},
				Container: &ateworkerpb.Container{
					ContainerSpec:          &ateworkerpb.ContainerSpec{Args: []string{"/app"}},
					DurableDirVolumeMounts: []*ateworkerpb.VolumeMount{{Name: "data", MountPath: dest}},
				},
			})
			want := systemMounts()
			i := slices.IndexFunc(want, func(m specs.Mount) bool { return m.Destination == dest })
			if i < 0 {
				t.Fatalf("no system mount at %q", dest)
			}
			want[i] = specs.Mount{Destination: dest, Type: "bind", Source: durableDir + "/data", Options: []string{"bind", "rw", "nodev"}}
			if !reflect.DeepEqual(spec.Mounts, want) {
				t.Errorf("Mounts =\n%+v\nwant\n%+v", spec.Mounts, want)
			}
		})
	}
}

// The container joins the network namespace worker creates for the actor.
func TestBuild_JoinsTheActorNetNS(t *testing.T) {
	spec := mustBuild(t, Options{ActorUID: "uid-a", Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}}}})
	i := slices.IndexFunc(spec.Linux.Namespaces, func(ns specs.LinuxNamespace) bool { return ns.Type == specs.NetworkNamespace })
	if i < 0 {
		t.Fatal("spec has no network namespace")
	}
	if got, want := spec.Linux.Namespaces[i].Path, nodepath.ActorNetNSPath("uid-a"); got != want {
		t.Errorf("network namespace path = %q, want %q", got, want)
	}
}

// A container in the actor's user namespace gets a read-only cgroup mount on
// both runtimes. On microVM it also gets a new user namespace whose IDs start
// at UserNamespaceHostID, for users and groups alike. On gVisor it gets none:
// runsc would apply it to its host-side processes only, and the actor would
// then see its rootfs owned by the overflow ID.
func TestUserNamespace(t *testing.T) {
	userNS := func(spec *specs.Spec) bool {
		return slices.ContainsFunc(spec.Linux.Namespaces, func(ns specs.LinuxNamespace) bool { return ns.Type == specs.UserNamespace }) ||
			spec.Linux.UIDMappings != nil || spec.Linux.GIDMappings != nil
	}
	hasCgroupMount := func(spec *specs.Spec) bool {
		return slices.ContainsFunc(spec.Mounts, func(m specs.Mount) bool {
			return m.Destination == "/sys/fs/cgroup" && m.Type == "cgroup" && slices.Contains(m.Options, "ro")
		})
	}
	ctr := &ateworkerpb.Container{Name: "app", ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}}}
	mapping := []specs.LinuxIDMapping{{ContainerID: 0, HostID: 65536, Size: 4294836224}}
	// The range ends at the largest valid ID: 4294967295 is (uid_t)-1.
	if end := uint64(mapping[0].HostID) + uint64(mapping[0].Size); end > 4294967295 {
		t.Errorf("mapping ends at host ID %d, past 4294967294", end-1)
	}

	for _, tc := range []struct {
		name          string
		userNamespace bool
		shape         func(*specs.Spec) error
		wantUserNS    bool
	}{
		{name: "microVM", shape: func(s *specs.Spec) error {
			return ShapeMicroVM(s, MicroVMOptions{ActorDirs: parityActorDirs, ContainerName: "app"})
		}},
		{name: "microVM user namespace", userNamespace: true, wantUserNS: true, shape: func(s *specs.Spec) error {
			return ShapeMicroVM(s, MicroVMOptions{ActorDirs: parityActorDirs, ContainerName: "app", UserNamespace: true})
		}},
		{name: "gVisor", shape: func(s *specs.Spec) error {
			ShapeGVisor(s, GVisorOptions{ActorUID: testActorUID, ActorDirs: parityActorDirs, ContainerName: "app"})
			return nil
		}},
		{name: "gVisor user namespace", userNamespace: true, shape: func(s *specs.Spec) error {
			ShapeGVisor(s, GVisorOptions{ActorUID: testActorUID, ActorDirs: parityActorDirs, ContainerName: "app"})
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := mustBuild(t, Options{Container: ctr, UserNamespace: tc.userNamespace})
			if err := tc.shape(spec); err != nil {
				t.Fatalf("shaping the spec: %v", err)
			}
			if got := hasCgroupMount(spec); got != tc.userNamespace {
				t.Errorf("read-only cgroup mount = %v, want %v; mounts %v", got, tc.userNamespace, spec.Mounts)
			}
			if got := userNS(spec); got != tc.wantUserNS {
				t.Errorf("user namespace = %v, want %v; namespaces %v, uid mappings %v", got, tc.wantUserNS, spec.Linux.Namespaces, spec.Linux.UIDMappings)
			}
			if tc.wantUserNS && (!reflect.DeepEqual(spec.Linux.UIDMappings, mapping) || !reflect.DeepEqual(spec.Linux.GIDMappings, mapping)) {
				t.Errorf("uid mappings %v, gid mappings %v; want %v for both", spec.Linux.UIDMappings, spec.Linux.GIDMappings, mapping)
			}
		})
	}
}

// Each device the container asks for becomes a world-usable character device
// owned by the container's root.
func TestBuild_Devices(t *testing.T) {
	spec := mustBuild(t, Options{Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{
		Args:    []string{"/app"},
		Devices: []string{"/dev/net/tun", "/dev/fuse"},
	}}})
	mode := os.FileMode(0o666)
	var root uint32
	want := []specs.LinuxDevice{
		{Path: "/dev/net/tun", Type: "c", Major: 10, Minor: 200, FileMode: &mode, UID: &root, GID: &root},
		{Path: "/dev/fuse", Type: "c", Major: 10, Minor: 229, FileMode: &mode, UID: &root, GID: &root},
	}
	if !reflect.DeepEqual(spec.Linux.Devices, want) {
		t.Errorf("Devices =\n%+v\nwant\n%+v", spec.Linux.Devices, want)
	}

	if _, err := Build(Options{Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}, Devices: []string{"/dev/kvm"}}}}); err == nil {
		t.Error("Build() with /dev/kvm = nil error, want an error")
	}
}

// Build knows every device the API admits.
func TestSandboxDevicesMatchAllowedDevices(t *testing.T) {
	if got, want := sets.KeySet(sandboxDevices), resources.AllowedDevices; !got.Equal(want) {
		t.Errorf("sandboxDevices = %v, resources.AllowedDevices = %v; want the same paths", sets.List(got), sets.List(want))
	}
}

// The resolved set lands in bounding, effective and permitted only.
func TestBuild_Capabilities(t *testing.T) {
	want := []string{"CAP_CHOWN", "CAP_KILL"}
	spec := mustBuild(t, Options{Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}, Capabilities: want}}})

	caps := spec.Process.Capabilities
	if caps == nil {
		t.Fatal("spec.Process.Capabilities is nil")
	}
	for _, set := range []struct {
		name string
		got  []string
	}{
		{"Bounding", caps.Bounding},
		{"Effective", caps.Effective},
		{"Permitted", caps.Permitted},
	} {
		if !slices.Equal(set.got, want) {
			t.Errorf("%s = %v, want %v", set.name, set.got, want)
		}
	}
	for _, set := range []struct {
		name string
		got  []string
	}{
		{"Inheritable", caps.Inheritable},
		{"Ambient", caps.Ambient},
	} {
		if len(set.got) != 0 {
			t.Errorf("%s = %v, want empty", set.name, set.got)
		}
	}
}

func TestBuild_ProcessUser(t *testing.T) {
	user := &ateworkerpb.ProcessUser{Uid: 65532, Gid: 65534, AdditionalGids: []uint32{44}}
	want := specs.User{UID: 65532, GID: 65534, AdditionalGids: []uint32{44}}
	if got := mustBuild(t, Options{Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}, User: user}}}).Process.User; !reflect.DeepEqual(got, want) {
		t.Errorf("Process.User = %+v, want %+v", got, want)
	}
	if got := mustBuild(t, Options{Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}}}}).Process.User; !reflect.DeepEqual(got, specs.User{}) {
		t.Errorf("Process.User = %+v, want root", got)
	}
}

func TestBuild_Cwd(t *testing.T) {
	if got := mustBuild(t, Options{Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}, Cwd: "/work"}}}).Process.Cwd; got != "/work" {
		t.Errorf("Process.Cwd = %q, want /work", got)
	}
	if got := mustBuild(t, Options{Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}}}}).Process.Cwd; got != "/" {
		t.Errorf("Process.Cwd = %q, want /", got)
	}
}

// A container that declares no capabilities gets none.
func TestBuild_NoCapabilities(t *testing.T) {
	spec := mustBuild(t, Options{Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}}}})

	caps := spec.Process.Capabilities
	if caps == nil {
		t.Fatal("spec.Process.Capabilities is nil")
	}
	for _, set := range []struct {
		name string
		got  []string
	}{
		{"Bounding", caps.Bounding},
		{"Effective", caps.Effective},
		{"Inheritable", caps.Inheritable},
		{"Permitted", caps.Permitted},
		{"Ambient", caps.Ambient},
	} {
		if len(set.got) != 0 {
			t.Errorf("%s = %v, want empty", set.name, set.got)
		}
	}
}

func TestSave(t *testing.T) {
	bundle := t.TempDir()
	want := mustBuild(t, Options{ActorUID: "uid-a", Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}}}})
	if err := Save(bundle, want); err != nil {
		t.Fatalf("Save() = %v", err)
	}
	b, err := os.ReadFile(filepath.Join(bundle, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got specs.Spec
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Hostname != want.Hostname || !slices.Equal(got.Process.Args, want.Process.Args) || len(got.Mounts) != len(want.Mounts) {
		t.Errorf("round trip changed the spec:\n got %+v\nwant %+v", got, want)
	}
}

func TestOCIResources(t *testing.T) {
	if got := ociResources(nil); got != nil {
		t.Errorf("ociResources(nil) = %v, want nil", got)
	}
	if got := ociResources(&ateworkerpb.ResourceRequirements{Limits: &ateworkerpb.Resources{}}); got != nil {
		t.Errorf("ociResources(zero) = %v, want nil so the spec is unchanged", got)
	}

	got := ociResources(&ateworkerpb.ResourceRequirements{Limits: &ateworkerpb.Resources{MemoryBytes: 268435456, CpuMillicores: 200}})
	if got == nil {
		t.Fatal("ociResources() = nil, want limits")
	}
	if got.Memory == nil || got.Memory.Limit == nil || *got.Memory.Limit != 268435456 {
		t.Errorf("Memory.Limit = %v, want 268435456", got.Memory)
	}
	// Assert the ratio rather than the literal quota: retuning the period must
	// keep quota/period equal to the declared milli-cores, and a test pinned to
	// a literal would pass while every container silently got the wrong share.
	if got.CPU == nil || got.CPU.Quota == nil || got.CPU.Period == nil {
		t.Fatalf("CPU = %v, want a quota and period", got.CPU)
	}
	if millis := *got.CPU.Quota * 1000 / int64(*got.CPU.Period); millis != 200 {
		t.Errorf("quota/period = %dm, want the declared 200m (quota=%d period=%d)",
			millis, *got.CPU.Quota, *got.CPU.Period)
	}
	if *got.CPU.Period != cpuQuotaPeriodUS {
		t.Errorf("CPU.Period = %d, want cpuQuotaPeriodUS (%d)", *got.CPU.Period, cpuQuotaPeriodUS)
	}
}

// The kernel rejects a CFS quota below 1ms, so a cpu limit under 10m must be
// raised to the floor rather than producing a spec the guest refuses with
// EINVAL at container create.
func TestOCIResources_ClampsQuotaToKernelMinimum(t *testing.T) {
	for _, millis := range []int64{1, 5, 9} {
		got := ociResources(&ateworkerpb.ResourceRequirements{Limits: &ateworkerpb.Resources{CpuMillicores: millis}})
		if got == nil || got.CPU == nil || got.CPU.Quota == nil {
			t.Fatalf("cpu=%dm: ociResources() = %v, want a quota", millis, got)
		}
		if *got.CPU.Quota < cpuQuotaMinUS {
			t.Errorf("cpu=%dm: quota = %d, want at least the kernel minimum %d",
				millis, *got.CPU.Quota, cpuQuotaMinUS)
		}
	}
	// At the floor the quota is exact, not clamped.
	got := ociResources(&ateworkerpb.ResourceRequirements{Limits: &ateworkerpb.Resources{CpuMillicores: 10}})
	if *got.CPU.Quota != cpuQuotaMinUS {
		t.Errorf("cpu=10m: quota = %d, want exactly %d", *got.CPU.Quota, cpuQuotaMinUS)
	}
}

// A negative limit must not produce a non-nil but empty LinuxResources, which
// would put a bare "resources": {} into the spec.
func TestOCIResources_NegativeIsUnset(t *testing.T) {
	if got := ociResources(&ateworkerpb.ResourceRequirements{Limits: &ateworkerpb.Resources{MemoryBytes: -1, CpuMillicores: -1}}); got != nil {
		t.Errorf("ociResources(negative) = %+v, want nil", got)
	}
}

// A container without limits carries no linux.resources at all.
func TestBuild_NoResourcesLeavesLinuxUntouched(t *testing.T) {
	spec := mustBuild(t, Options{Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{Args: []string{"/app"}}}})
	if spec.Linux.Resources != nil {
		t.Errorf("Linux.Resources = %v, want nil when no limits are declared", spec.Linux.Resources)
	}
}

func TestBuild_ResourcesApplied(t *testing.T) {
	spec := mustBuild(t, Options{Container: &ateworkerpb.Container{ContainerSpec: &ateworkerpb.ContainerSpec{
		Args:      []string{"/app"},
		Resources: &ateworkerpb.ResourceRequirements{Limits: &ateworkerpb.Resources{MemoryBytes: 67108864}},
	}}})
	if spec.Linux.Resources == nil || spec.Linux.Resources.Memory == nil {
		t.Fatalf("Linux.Resources = %v, want a memory limit", spec.Linux.Resources)
	}
	if *spec.Linux.Resources.Memory.Limit != 67108864 {
		t.Errorf("Memory.Limit = %d, want 67108864", *spec.Linux.Resources.Memory.Limit)
	}
}
