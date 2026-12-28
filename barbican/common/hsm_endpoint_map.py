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

import json
import threading

from barbican.common import config
from barbican.common import utils

CONF = config.CONF
LOG = utils.getLogger(__name__)

_REQUIRED_ENTRY_KEYS = frozenset({
    "vendor", "availability_zone", "host",
})

_map = None
_map_lock = threading.Lock()


class HSMEndpointMapError(Exception):
    """Tenant-facing lookup/validation error for the HSM endpoint map."""


class HSMEndpointMapConfigError(Exception):
    """Operator-facing configuration error for the HSM endpoint map."""


def _parse_entry(raw, index):
    try:
        data = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise HSMEndpointMapConfigError(
            f"[hsm_endpoint_map] entry #{index} is not valid JSON: {exc}"
        )
    if not isinstance(data, dict):
        raise HSMEndpointMapConfigError(
            f"[hsm_endpoint_map] entry #{index} must be a JSON object"
        )
    missing = _REQUIRED_ENTRY_KEYS - data.keys()
    if missing:
        raise HSMEndpointMapConfigError(
            f"[hsm_endpoint_map] entry #{index} missing keys: "
            f"{sorted(missing)}"
        )
    extra = data.keys() - _REQUIRED_ENTRY_KEYS
    if extra:
        raise HSMEndpointMapConfigError(
            f"[hsm_endpoint_map] entry #{index} has unknown keys: "
            f"{sorted(extra)}"
        )

    host = data["host"]
    if not isinstance(host, str) or not host.strip():
        raise HSMEndpointMapConfigError(
            f"[hsm_endpoint_map] entry #{index} has invalid host"
        )

    return data


def _load_map():
    # oslo_config's find_config_files can return the same config file twice.
    seen_raw = set()
    entries = []
    for raw in CONF.hsm_endpoint_map.entry or []:
        if raw in seen_raw:
            continue
        seen_raw.add(raw)
        entries.append(raw)

    result = {}
    for i, raw in enumerate(entries):
        parsed = _parse_entry(raw, i)
        key = (parsed["vendor"], parsed["availability_zone"])
        if key in result:
            raise HSMEndpointMapConfigError(
                f"[hsm_endpoint_map] duplicate entry for vendor="
                f"{key[0]!r}, availability_zone={key[1]!r}"
            )
        result[key] = parsed["host"]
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


def resolve(vendor, endpoints):
    """Turn tenant endpoints into stored endpoint rows.

    Converts `[{availability_zone, port}, ...]` into the
    `[{host, port, order}, ...]` shape stored on
    `ProjectTokenConfig.endpoints`.
    """
    if not endpoints:
        raise HSMEndpointMapError("At least one endpoint is required")

    mapping = _get_map()
    seen = set()
    out = []
    for i, ep in enumerate(endpoints):
        az = ep.get("availability_zone") if isinstance(ep, dict) else None
        port = ep.get("port") if isinstance(ep, dict) else None
        if not az or not isinstance(az, str):
            raise HSMEndpointMapError(
                f"endpoint #{i} has invalid availability_zone"
            )
        if not isinstance(port, int) or isinstance(port, bool) \
                or not 1 <= port <= 65535:
            raise HSMEndpointMapError(
                f"endpoint #{i} has invalid port"
            )

        pair = (az, port)
        if pair in seen:
            raise HSMEndpointMapError(
                f"duplicate endpoint (availability_zone={az!r}, port={port})"
            )
        seen.add(pair)

        host = mapping.get((vendor, az))
        if host is None:
            raise HSMEndpointMapError(
                f"no endpoint configured for vendor={vendor!r}, "
                f"availability_zone={az!r}"
            )
        out.append({
            "host": host,
            "port": port,
            "availability_zone": az,
            "order": i,
        })
    return out
