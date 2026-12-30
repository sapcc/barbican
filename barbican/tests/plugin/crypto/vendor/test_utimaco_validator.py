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
