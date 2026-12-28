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

import os
import tempfile
import threading

from barbican.common import utils
from barbican.plugin.crypto.vendor import base

LOG = utils.getLogger(__name__)

_DEFAULT_PKCS11_LIBRARY_PATH = "/utimaco/lib/libcs_pkcs11_R3.so"
_FAILOVER_INTERVAL = 5
_CS_PKCS11_R3_CFG = "CS_PKCS11_R3_CFG"
_VALIDATE_KEYS_LOCK = threading.Lock()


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
    """Utimaco: serial-only slot resolution + cfg rewrite before PKCS#11."""

    def validate_args(self, args):
        # token_serial_number / token_label are not used for Utimaco slot
        # resolution. slot_id selects the HSM slot via SlotCount in the
        # rendered cfg (slots 0..slot_id are exposed, 1:1 with HSM slots);
        # None is treated as 0.
        slot = getattr(args, "slot_id", None)
        if slot is None:
            return
        try:
            slot = int(slot)
        except (TypeError, ValueError):
            raise ValueError(f"--slot-id must be an integer, got {slot!r}")
        if slot < 0:
            raise ValueError(f"--slot-id must be non-negative, got {slot}")

    def validate_keys(self, endpoints, args, library_path=None):
        # Lazy import: pkcs11 pulls in the vendor library at import time
        # on some hosts, which the unit tests should not require.
        from barbican.plugin.crypto import pkcs11

        lib = library_path or _DEFAULT_PKCS11_LIBRARY_PATH
        fallback_interval = (
            _FAILOVER_INTERVAL
            if getattr(args, "cluster_mode", "loadbalance") == "failover"
            else 0
        )
        slot_id = int(getattr(args, "slot_id", None) or 0)
        cfg_content = render_utimaco_cfg(
            endpoints,
            fallback_interval=fallback_interval,
            slot_id=slot_id,
        )
        tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=".cfg", delete=False, prefix="hsm_"
        )
        prev_cfg = os.environ.get(_CS_PKCS11_R3_CFG)
        had_cfg = _CS_PKCS11_R3_CFG in os.environ
        with _VALIDATE_KEYS_LOCK:
            try:
                tmp.write(cfg_content)
                tmp.close()
                os.environ[_CS_PKCS11_R3_CFG] = tmp.name
                p11 = pkcs11.PKCS11(
                    library_path=lib,
                    login_passphrase=args.pin,
                    slot_id=slot_id,
                    token_serial_number=None,
                    token_labels=None,
                    encryption_mechanism="CKM_AES_CBC",
                    hmac_mechanism="CKM_SHA256_HMAC",
                    key_wrap_mechanism="CKM_AES_CBC_PAD",
                )
                session = p11.get_session()
                try:
                    hmac_key_type = (
                        getattr(args, "hmac_key_type", None) or "CKK_AES"
                    )
                    for label, kind, key_type in [
                        (args.mkek_label, "MKEK", "CKK_AES"),
                        (args.hmac_label, "HMAC", hmac_key_type),
                    ]:
                        handle = p11.get_key_handle(key_type, label, session)
                        if handle is None:
                            raise RuntimeError(
                                f"{kind} key '{label}' not found on HSM"
                            )
                        LOG.info(
                            "%s key '%s' found on HSM (handle=%s)",
                            kind, label, handle,
                        )
                finally:
                    p11.return_session(session)
            finally:
                if had_cfg:
                    os.environ[_CS_PKCS11_R3_CFG] = prev_cfg
                else:
                    os.environ.pop(_CS_PKCS11_R3_CFG, None)
                try:
                    os.unlink(tmp.name)
                except OSError:
                    pass
