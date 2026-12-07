# Copyright (c) 2025 SAP SE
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

import argparse
import os
from unittest import mock

from barbican.plugin.crypto.vendor import utimaco
from barbican.tests import utils


class WhenRenderingUtimacoCfg(utils.BaseTestCase):

    def test_endpoints_ordered_by_order_field(self):
        endpoints = [
            {"host": "h2", "port": 4002, "order": 1},
            {"host": "h1", "port": 4001, "order": 0},
        ]
        cfg = utimaco.render_utimaco_cfg(endpoints)
        self.assertIn("Devices = { 4001@h1 4002@h2 }\n", cfg)
        self.assertIn("[HSMCluster]", cfg)
        self.assertIn("[Global]", cfg)
        self.assertIn("FallbackInterval = 0\n", cfg)
        self.assertIn("SlotCount = 1\n", cfg)

    def test_slot_id_sets_slot_count(self):
        """SlotCount = slot_id + 1 so HSM slot `slot_id` is exposed."""
        cfg = utimaco.render_utimaco_cfg(
            [{"host": "h", "port": 1, "order": 0}], slot_id=5
        )
        self.assertIn("SlotCount = 6\n", cfg)

    def test_negative_slot_id_rejected(self):
        self.assertRaises(
            ValueError,
            utimaco.render_utimaco_cfg,
            [{"host": "h", "port": 1, "order": 0}], slot_id=-1,
        )

    def test_single_endpoint(self):
        cfg = utimaco.render_utimaco_cfg(
            [{"host": "10.0.0.1", "port": 4001, "order": 0}]
        )
        self.assertIn("Devices = 4001@10.0.0.1\n", cfg)

    def test_custom_logpath(self):
        cfg = utimaco.render_utimaco_cfg(
            [{"host": "h", "port": 1, "order": 0}], logpath="/var/log/hsm"
        )
        self.assertIn("Logpath = /var/log/hsm\n", cfg)

    def test_failover_interval_sets_mode(self):
        """fallback_interval > 0 selects failover mode per vendor docs."""
        cfg = utimaco.render_utimaco_cfg(
            [{"host": "h", "port": 1, "order": 0}], fallback_interval=30
        )
        self.assertIn("FallbackInterval = 30\n", cfg)


class WhenValidatingUtimacoArgs(utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.validator = utimaco.UtimacoValidator()

    def test_accepts_without_any_identifier(self):
        args = argparse.Namespace(
            token_serial_number=None, slot_id=None, token_label=None,
        )
        self.validator.validate_args(args)  # does not raise

    def test_accepts_non_negative_slot_id(self):
        args = argparse.Namespace(
            token_serial_number=None, slot_id=5, token_label=None,
        )
        self.validator.validate_args(args)  # does not raise

    def test_rejects_negative_slot_id(self):
        args = argparse.Namespace(
            token_serial_number=None, slot_id=-1, token_label=None,
        )
        self.assertRaises(ValueError, self.validator.validate_args, args)

    def test_rejects_non_integer_slot_id(self):
        args = argparse.Namespace(
            token_serial_number=None, slot_id="abc", token_label=None,
        )
        self.assertRaises(ValueError, self.validator.validate_args, args)

    def test_build_metadata_is_none_by_default(self):
        args = argparse.Namespace(token_serial_number=None)
        self.assertIsNone(self.validator.build_metadata(args, []))


class WhenValidatingUtimacoKeys(utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.validator = utimaco.UtimacoValidator()
        self.endpoints = [{"host": "h", "port": 4001, "order": 0}]
        self.args = argparse.Namespace(
            password="pw",
            token_serial_number=None,
            slot_id=None,
            mkek_label="mkek",
            hmac_label="hmac",
            cluster_mode="loadbalance",
        )

    def test_writes_cfg_and_opens_pkcs11_at_slot_zero(self):
        """Default slot_id=None → cfg SlotCount=1, PKCS11 slot_id=0."""
        captured = {}

        class FakeSession:
            pass

        class FakePKCS11:
            def __init__(fake_self, **kwargs):
                captured["ctor"] = kwargs
                cfg_path = os.environ["CS_PKCS11_R3_CFG"]
                with open(cfg_path) as fh:
                    captured["cfg_contents"] = fh.read()
                captured["cfg_path"] = cfg_path

            def get_session(fake_self):
                return FakeSession()

            def return_session(fake_self, _):
                captured["returned"] = True

            def get_key_handle(fake_self, _ckk, label, _session):
                captured.setdefault("labels", []).append(label)
                return 42

        with mock.patch(
            "barbican.plugin.crypto.pkcs11.PKCS11", FakePKCS11
        ):
            self.validator.validate_keys(self.endpoints, self.args)

        self.assertEqual(captured["ctor"]["slot_id"], 0)
        self.assertIsNone(captured["ctor"]["token_serial_number"])
        self.assertIsNone(captured["ctor"]["token_labels"])
        self.assertEqual(
            captured["cfg_contents"],
            utimaco.render_utimaco_cfg(self.endpoints),
        )
        self.assertIn("SlotCount = 1\n", captured["cfg_contents"])
        # loadbalance: FallbackInterval = 0
        self.assertIn("FallbackInterval = 0\n", captured["cfg_contents"])
        # Temp cfg is deleted after validate_keys returns.
        self.assertFalse(os.path.exists(captured["cfg_path"]))
        self.assertEqual(captured["labels"], ["mkek", "hmac"])
        self.assertTrue(captured["returned"])

    def test_non_zero_slot_id_flows_to_cfg_and_pkcs11(self):
        """slot_id=5 → cfg SlotCount=6, PKCS11 slot_id=5."""
        captured = {}

        class FakePKCS11:
            def __init__(fake_self, **kwargs):
                captured["ctor"] = kwargs
                with open(os.environ["CS_PKCS11_R3_CFG"]) as fh:
                    captured["cfg"] = fh.read()

            def get_session(fake_self):
                return object()

            def return_session(fake_self, _):
                pass

            def get_key_handle(fake_self, *a, **kw):
                return 1

        self.args.slot_id = 5

        with mock.patch(
            "barbican.plugin.crypto.pkcs11.PKCS11", FakePKCS11
        ):
            self.validator.validate_keys(self.endpoints, self.args)

        self.assertEqual(captured["ctor"]["slot_id"], 5)
        self.assertIn("SlotCount = 6\n", captured["cfg"])

    def test_failover_mode_sets_fallback_interval(self):
        """cluster_mode=failover writes module _FAILOVER_INTERVAL into cfg."""
        captured = {}

        class FakePKCS11:
            def __init__(fake_self, **kwargs):
                with open(os.environ["CS_PKCS11_R3_CFG"]) as fh:
                    captured["cfg"] = fh.read()

            def get_session(fake_self):
                return object()

            def return_session(fake_self, _):
                pass

            def get_key_handle(fake_self, *a, **kw):
                return 1

        self.args.cluster_mode = "failover"

        with mock.patch(
            "barbican.plugin.crypto.pkcs11.PKCS11", FakePKCS11
        ):
            self.validator.validate_keys(self.endpoints, self.args)

        self.assertIn(
            f"FallbackInterval = {utimaco._FAILOVER_INTERVAL}\n",
            captured["cfg"],
        )

    def test_missing_key_raises(self):
        class FakePKCS11:
            def __init__(fake_self, **kwargs):
                pass

            def get_session(fake_self):
                return object()

            def return_session(fake_self, _):
                pass

            def get_key_handle(fake_self, _ckk, _label, _session):
                return None

        with mock.patch(
            "barbican.plugin.crypto.pkcs11.PKCS11", FakePKCS11
        ):
            self.assertRaises(
                RuntimeError,
                self.validator.validate_keys, self.endpoints, self.args,
            )
