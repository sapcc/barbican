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

import tempfile

from barbican.common import utils
from barbican.plugin.crypto.vendor import base

LOG = utils.getLogger(__name__)

_FAILOVER_INTERVAL = 5


def render_utimaco_cfg(
    endpoints, fallback_interval=0, logpath=None, slot_id=0
):
    """Render a Utimaco PKCS#11 cfg file for the given endpoints.

    Emits one `[HSMCluster]` block whose `Devices` line lists every
    endpoint ordered by ascending `order`.

    `fallback_interval` controls the driver's cluster behavior
    (CryptoServer SDK PKCS#11 Developer's Guide):
      * 0 (default) -> load-balancing mode: requests are spread across
        all devices in the cluster.
      * N > 0       -> failover mode: devices are tried in priority
        order; after a device fails, the driver retries it every N
        seconds to fall back to it.
    """
    ordered = sorted(endpoints, key=lambda ep: ep["order"])
    pairs = [f"{ep['port']}@{ep['host']}" for ep in ordered]
    if len(pairs) == 1:
        devices_value = pairs[0]
    else:
        devices_value = "{ " + " ".join(pairs) + " }"
    slot_id = int(slot_id or 0)
    if slot_id < 0:
        raise ValueError(f"slot_id must be non-negative, got {slot_id}")
    return (
        "[Global]\n"
        f"Logpath = {logpath or tempfile.gettempdir()}\n"
        "Logging = 4\n"
        "SlotMultiSession = true\n"
        f"SlotCount = {slot_id + 1}\n"
        f"FallbackInterval = {int(fallback_interval)}\n"
        "\n"
        "[HSMCluster]\n"
        f"Devices = {devices_value}\n"
    )


class UtimacoValidator(base.VendorValidator):

    def validate_args(self, args):
        # token_serial_number / token_label are not used for Utimaco slot
        # resolution.
        slot = getattr(args, "slot_id", None)
        if slot is None:
            return
        try:
            slot = int(slot)
        except (TypeError, ValueError):
            raise ValueError(f"--slot-id must be an integer, got {slot!r}")
        if slot < 0:
            raise ValueError(f"--slot-id must be non-negative, got {slot}")
