# Changelog

The user-visible changes to the `substrate` chart: values, defaults, rendered objects and upgrade steps. The chart version is the release version.

## Unreleased

### Added

- The first version of the chart, as a preview for new installs only.

### Changed

- The Envoy egress gateway refuses private addresses unless the matching exact-host rule sets `privateAddresses: PRIVATE_ADDRESSES_ALLOW`.
