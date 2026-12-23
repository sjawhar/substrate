# Changelog

The user-visible changes to the `substrate` chart: values, defaults, rendered objects and upgrade steps. The chart version is the release version.

## Unreleased

### Added

- The first version of the chart, as a preview for new installs only.
- When `atenetEgress.replicas` exceeds one, spread the gateway pods across nodes when possible and allow at most one pod to be unavailable during voluntary evictions.

### Changed

- The Envoy egress gateway refuses private addresses unless the matching exact-host rule sets `privateAddresses: PRIVATE_ADDRESSES_ALLOW`.
