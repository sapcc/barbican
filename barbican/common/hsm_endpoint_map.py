# Copyright (c) 2026 SAP SE
# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

"""
Resolves `(vendor, availability_zone)` pairs into concrete HSM endpoints
`{host, port}` suitable for `ProjectTokenConfig.endpoints`.

The map lives in `barbican.conf` under `[hsm_endpoint_map]` as repeated
`entry = <json>` lines. Each JSON object must have keys: `vendor`,
`availability_zone`, `host`, `port`. The map is parsed and validated
once on first use, then cached in-process.
"""

import json
import threading

from oslo_config import cfg

from barbican.common import utils

CONF = cfg.CONF
LOG = utils.getLogger(__name__)

_REQUIRED_ENTRY_KEYS = frozenset({
    "vendor", "availability_zone", "host", "port",
})

_map = None
_map_lock = threading.Lock()


class HSMEndpointMapError(Exception):
    """Configuration or lookup error for the HSM endpoint map."""


def _parse_entry(raw, index):
    try:
        data = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise HSMEndpointMapError(
            f"[hsm_endpoint_map] entry #{index} is not valid JSON: {exc}"
        )
    if not isinstance(data, dict):
        raise HSMEndpointMapError(
            f"[hsm_endpoint_map] entry #{index} must be a JSON object"
        )
    missing = _REQUIRED_ENTRY_KEYS - data.keys()
    if missing:
        raise HSMEndpointMapError(
            f"[hsm_endpoint_map] entry #{index} missing keys: "
            f"{sorted(missing)}"
        )
    extra = data.keys() - _REQUIRED_ENTRY_KEYS
    if extra:
        raise HSMEndpointMapError(
            f"[hsm_endpoint_map] entry #{index} has unknown keys: "
            f"{sorted(extra)}"
        )

    host = data["host"]
    if not isinstance(host, str) or not host.strip():
        raise HSMEndpointMapError(
            f"[hsm_endpoint_map] entry #{index} has invalid host"
        )
    port = data["port"]
    if not isinstance(port, int) or isinstance(port, bool) \
            or not 1 <= port <= 65535:
        raise HSMEndpointMapError(
            f"[hsm_endpoint_map] entry #{index} port must be an integer "
            "between 1 and 65535"
        )

    return {
        "vendor": data["vendor"],
        "availability_zone": data["availability_zone"],
        "host": host,
        "port": port,
    }


def _load_map():
    entries = CONF.hsm_endpoint_map.entry or []
    result = {}
    for i, raw in enumerate(entries):
        parsed = _parse_entry(raw, i)
        key = (parsed["vendor"], parsed["availability_zone"])
        if key in result:
            raise HSMEndpointMapError(
                f"[hsm_endpoint_map] duplicate entry for vendor="
                f"{key[0]!r}, availability_zone={key[1]!r}"
            )
        result[key] = {"host": parsed["host"], "port": parsed["port"]}
    LOG.info("Loaded %d HSM endpoint map entries", len(result))
    return result


def _get_map():
    global _map
    if _map is None:
        with _map_lock:
            if _map is None:
                _map = _load_map()
    return _map


def reset_cache():
    """Drop the cached map. Intended for tests and config reloads."""
    global _map
    with _map_lock:
        _map = None


def resolve(vendor, availability_zones):
    """Resolve an ordered list of availability-zone strings into
    `[{host, port}]`. The returned list preserves input order; callers
    assign `order` to endpoint records.

    Raises HSMEndpointMapError on empty input, duplicate AZs, or any
    (vendor, availability_zone) that is not present in the configured map.
    """
    if not availability_zones:
        raise HSMEndpointMapError(
            "At least one availability_zone is required"
        )

    mapping = _get_map()
    seen = set()
    endpoints = []
    for i, az in enumerate(availability_zones):
        if not az or not isinstance(az, str):
            raise HSMEndpointMapError(
                f"endpoint #{i} has invalid availability_zone"
            )
        if az in seen:
            raise HSMEndpointMapError(
                f"duplicate availability_zone {az!r}"
            )
        seen.add(az)

        lookup_key = (vendor, az)
        hostport = mapping.get(lookup_key)
        if hostport is None:
            raise HSMEndpointMapError(
                f"no endpoint configured for vendor={vendor!r}, "
                f"availability_zone={az!r}"
            )
        endpoints.append({
            "host": hostport["host"],
            "port": hostport["port"],
        })
    return endpoints
