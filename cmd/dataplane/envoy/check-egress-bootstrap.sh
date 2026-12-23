#!/bin/sh
# Copyright 2026 The Agent Substrate Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -eu
: "${ATE_EGRESS_DENIED_ADDRESS_RANGES_HASH:?missing pod deny-list hash}"
if [ "$#" -lt 3 ] || [ "$2" != -c ]; then
    echo 'expected the Envoy entrypoint followed by -c and a bootstrap path' >&2
    exit 1
fi
entrypoint=$1
# The projection changes symlink targets. Start Envoy on the same immutable
# generation we checked, even if the projection changes before exec.
bootstrap=$(readlink -f -- "$3")
shift 3
if ! grep -Fqx -- "# ate-egress-deny-sha256: $ATE_EGRESS_DENIED_ADDRESS_RANGES_HASH" "$bootstrap"; then
    echo 'mounted Envoy bootstrap does not match pod deny list' >&2
    exit 1
fi
exec "$entrypoint" -c "$bootstrap" "$@"
