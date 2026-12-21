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

// Package ocispec builds the runtime-neutral OCI spec for actor bundles, which
// each worker shapes for its runtime.
package ocispec

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/opencontainers/runtime-spec/specs-go"
	"go.ate.dev/substrate/internal/imagecache"
	"go.ate.dev/substrate/internal/nodepath"
	"go.ate.dev/substrate/internal/proto/ateworkerpb"
)

// specFile is the OCI spec file name within a bundle.
const specFile = "config.json"

// Hostname is the UTS hostname for actor containers.
const Hostname = "actor"

// Options describes one actor container.
type Options struct {
	// ActorUID names the actor's network namespace.
	ActorUID string
	// ActorDirs are the actor's directories the bind mount sources are joined
	// from, one subdirectory per volume name.
	ActorDirs *ateworkerpb.ActorDirs
	// Container carries the process and its volume mounts.
	Container *ateworkerpb.Container
	// UserNamespace runs the container in the actor's user namespace: the
	// template sets host_users false. Build adds what a nested container
	// runtime needs; ShapeMicroVM adds the namespace itself. On gVisor the
	// Sentry is already the actor's own kernel, and its containers keep the
	// Sentry's IDs: runsc applies an OCI user namespace only to its host-side
	// processes, not inside the sandbox.
	UserNamespace bool
}

// A microVM actor's user namespace maps container IDs 0 to
// UserNamespaceSize-1 to the guest kernel's IDs from UserNamespaceHostID up.
// The guest's own IDs below UserNamespaceHostID, root's among them, stay
// outside it. The size is the largest multiple of 65536 that fits, as the
// kubelet sizes its pod ranges, so subordinate ID ranges such as 100000:65536
// fit inside.
const (
	UserNamespaceHostID = 65536
	UserNamespaceSize   = 65534 * 65536
)

// userNamespaceMappings returns the actor's user namespace mapping, the same
// for user and group IDs.
func userNamespaceMappings() []specs.LinuxIDMapping {
	return []specs.LinuxIDMapping{{ContainerID: 0, HostID: UserNamespaceHostID, Size: UserNamespaceSize}}
}

// sandboxDevice is a character device of the sandbox kernel.
type sandboxDevice struct{ major, minor int64 }

// sandboxDevices are the devices resources.AllowedDevices names. Both the
// guest kernel and the Sentry use the Linux numbers.
var sandboxDevices = map[string]sandboxDevice{
	"/dev/fuse":    {10, 229},
	"/dev/net/tun": {10, 200},
}

// linuxDevices returns the OCI device entries for paths, which atelet
// validated against resources.AllowedDevices.
func linuxDevices(paths []string) ([]specs.LinuxDevice, error) {
	var out []specs.LinuxDevice
	for _, p := range paths {
		d, ok := sandboxDevices[p]
		if !ok {
			return nil, fmt.Errorf("unknown device %q", p)
		}
		mode := os.FileMode(0o666)
		var root uint32
		out = append(out, specs.LinuxDevice{Path: p, Type: "c", Major: d.major, Minor: d.minor, FileMode: &mode, UID: &root, GID: &root})
	}
	return out, nil
}

const (
	// cpuQuotaPeriodUS is the CFS period the CPU quota is expressed against: a
	// container limited to N milli-cores may run for N/1000 of every period.
	cpuQuotaPeriodUS = 100000
	// cpuQuotaMinUS is the smallest quota the kernel accepts. tg_set_cfs_bandwidth
	// rejects a quota below 1ms, so a limit under
	// cpuQuotaMinUS*1000/cpuQuotaPeriodUS milli-cores (10m) is raised to this
	// floor rather than producing a spec the guest refuses.
	cpuQuotaMinUS = 1000
)

// ociResources maps the resolved limits onto the OCI spec's linux.resources.
// Returns nil when nothing is set, so the spec carries no linux.resources at
// all for a container that declares no limits.
func ociResources(r *ateworkerpb.ResourceRequirements) *specs.LinuxResources {
	l := r.GetLimits()
	if l.GetMemoryBytes() <= 0 && l.GetCpuMillicores() <= 0 {
		return nil
	}
	out := &specs.LinuxResources{}
	if b := l.GetMemoryBytes(); b > 0 {
		out.Memory = &specs.LinuxMemory{Limit: &b}
	}
	if m := l.GetCpuMillicores(); m > 0 {
		quota := max(m*cpuQuotaPeriodUS/1000, cpuQuotaMinUS)
		period := uint64(cpuQuotaPeriodUS)
		out.CPU = &specs.LinuxCPU{Quota: &quota, Period: &period}
	}
	return out
}

// BuildSandbox returns the OCI spec of a sandbox with no root container: the
// hostname and namespaces, and no process, rootfs, or mounts.
func BuildSandbox(actorUID string) *specs.Spec {
	return &specs.Spec{
		Hostname: Hostname,
		Linux:    &specs.Linux{Namespaces: namespaces(actorUID)},
	}
}

// namespaces returns the namespaces of an actor's sandbox and containers. The
// network namespace is the actor's.
func namespaces(actorUID string) []specs.LinuxNamespace {
	return []specs.LinuxNamespace{
		{Type: "pid"},
		{Type: "network", Path: nodepath.ActorNetNSPath(actorUID)},
		{Type: "ipc"},
		{Type: "uts"},
		{Type: "mount"},
	}
}

// processUser maps the resolved identity onto the OCI process. nil is root.
func processUser(u *ateworkerpb.ProcessUser) specs.User {
	return specs.User{UID: u.GetUid(), GID: u.GetGid(), AdditionalGids: u.GetAdditionalGids()}
}

// systemMounts returns the system mounts of an actor container. ShapeGVisor
// removes the parts runsc does not use. Like containerd's CRI plugin, it has no
// /run mount, so the image's /run shows through.
func systemMounts() []specs.Mount {
	return []specs.Mount{
		{Destination: "/proc", Type: "proc", Source: "proc", Options: []string{"nosuid", "noexec", "nodev"}},
		{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		{Destination: "/dev/pts", Type: "devpts", Source: "devpts", Options: []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"}},
		{Destination: "/dev/mqueue", Type: "mqueue", Source: "mqueue", Options: []string{"nosuid", "noexec", "nodev"}},
		{Destination: "/dev/shm", Type: "tmpfs", Source: "shm", Options: []string{"nosuid", "noexec", "nodev", "mode=1777", "size=65536k"}},
		{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: []string{"nosuid", "noexec", "nodev", "ro"}},
		{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", "mode=1777"}},
	}
}

// Build returns a runtime-neutral OCI spec for an actor container. It errors
// on a device it does not know.
func Build(o Options) (*specs.Spec, error) {
	container := o.Container
	containerSpec := container.GetContainerSpec()
	devices, err := linuxDevices(containerSpec.GetDevices())
	if err != nil {
		return nil, err
	}
	spec := &specs.Spec{
		Process: &specs.Process{
			User: processUser(containerSpec.GetUser()),
			Args: containerSpec.GetArgs(),
			Env:  containerSpec.GetEnv(),
			Cwd:  cmp.Or(containerSpec.GetCwd(), "/"),
			Capabilities: &specs.LinuxCapabilities{
				Bounding:  containerSpec.GetCapabilities(),
				Effective: containerSpec.GetCapabilities(),
				Permitted: containerSpec.GetCapabilities(),
				// Inheritable and Ambient stay empty; capabilities inherit via
				// Bounding.
				//
				// TODO(gvisor.dev/issue/3166): support ambient capabilities
			},
			Rlimits: []specs.POSIXRlimit{
				{
					Type: "RLIMIT_NOFILE",
					// NOTE: raised from 1024 because proxy-heavy actors ran out
					// of sockets; 1048576 is the kernel's default fs.nr_open.
					Hard: 1048576,
					Soft: 1048576,
				},
			},
		},
		Root: &specs.Root{
			Path:     "rootfs",
			Readonly: false,
		},
		Hostname: Hostname,
		Mounts:   systemMounts(),
		Linux: &specs.Linux{
			Namespaces: namespaces(o.ActorUID),
			Resources:  ociResources(containerSpec.GetResources()),
			Devices:    devices,
		},
	}
	if o.UserNamespace {
		// Like containerd's CRI plugin, give the container a read-only cgroup
		// mount: a container runtime nested in it, such as rootless Docker's
		// runc, refuses to start containers without one.
		spec.Mounts = append(spec.Mounts, specs.Mount{Destination: "/sys/fs/cgroup", Type: "cgroup", Source: "cgroup", Options: []string{"nosuid", "noexec", "nodev", "relatime", "ro"}})
	}

	// Mount order across volume kinds does not matter: the API rejects mounts
	// that nest under one another. A volume at a system mount path, such as
	// /tmp, replaces that mount in place.
	// nodev: the runtime must not honor a device node on a volume.
	bind := func(dest, src, mode string) {
		m := specs.Mount{
			Destination: dest,
			Type:        "bind",
			Source:      src,
			Options:     []string{"bind", mode, "nodev"},
		}
		if i := slices.IndexFunc(spec.Mounts, func(s specs.Mount) bool { return s.Destination == dest }); i >= 0 {
			spec.Mounts[i] = m
			return
		}
		spec.Mounts = append(spec.Mounts, m)
	}
	actorDirs := o.ActorDirs
	for _, m := range container.GetDurableDirVolumeMounts() {
		bind(m.GetMountPath(), filepath.Join(actorDirs.GetDurableDirVolumeMountsDir(), m.GetName()), "rw")
	}
	for _, m := range container.GetExternalVolumeMounts() {
		bind(m.GetMountPath(), filepath.Join(actorDirs.GetExternalVolumeMountsDir(), m.GetName()), "rw")
	}
	for _, m := range container.GetSystemInfoVolumeMounts() {
		bind(m.GetMountPath(), filepath.Join(actorDirs.GetSystemInfoVolumeRootsDir(), m.GetName()), "ro")
	}
	bundlePath := filepath.Join(actorDirs.GetOciBundleDir(), container.GetName())
	for _, m := range container.GetImageVolumeMounts() {
		bind(m.GetMountPath(), imagecache.ImageVolumeMountPath(bundlePath, m.GetName()), "ro")
	}

	return spec, nil
}

// Save writes spec as the OCI spec of the bundle at bundlePath.
func Save(bundlePath string, spec *specs.Spec) error {
	specPath := path.Join(bundlePath, specFile)
	b, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling %q: %w", specPath, err)
	}
	if err := os.WriteFile(specPath, b, 0o600); err != nil {
		return fmt.Errorf("writing %q: %w", specPath, err)
	}
	return nil
}
