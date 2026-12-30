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

from oslo_config import cfg

from barbican.common import hsm_endpoint_map
from barbican.tests import utils as test_utils

CONF = cfg.CONF


def _entry(**overrides):
    base = {
        "vendor": "utimaco",
        "availability_zone": "eu-de-1a",
        "host": "10.0.0.1",
    }
    base.update(overrides)
    return json.dumps(base)


class WhenTestingHSMEndpointMap(test_utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.addCleanup(hsm_endpoint_map.reset_cache)
        hsm_endpoint_map.reset_cache()

    def _set_entries(self, entries):
        CONF.set_override("entry", entries, group="hsm_endpoint_map")
        self.addCleanup(CONF.clear_override, "entry",
                        group="hsm_endpoint_map")

    def test_resolve_single_endpoint(self):
        self._set_entries([_entry()])
        result = hsm_endpoint_map.resolve(
            "utimaco",
            [{"availability_zone": "eu-de-1a", "port": 4009}],
        )
        self.assertEqual(
            [{
                "host": "10.0.0.1",
                "port": 4009,
                "availability_zone": "eu-de-1a",
                "order": 0,
            }],
            result,
        )

    def test_resolve_multi_endpoint_preserves_order(self):
        self._set_entries([
            _entry(availability_zone="eu-de-1a", host="10.0.0.1"),
            _entry(availability_zone="eu-de-1b", host="10.0.0.2"),
        ])
        result = hsm_endpoint_map.resolve(
            "utimaco",
            [
                {"availability_zone": "eu-de-1b", "port": 4010},
                {"availability_zone": "eu-de-1a", "port": 4009},
            ],
        )
        self.assertEqual(
            [
                {"host": "10.0.0.2", "port": 4010,
                 "availability_zone": "eu-de-1b", "order": 0},
                {"host": "10.0.0.1", "port": 4009,
                 "availability_zone": "eu-de-1a", "order": 1},
            ],
            result,
        )

    def test_resolve_rejects_empty_list(self):
        self._set_entries([_entry()])
        self.assertRaises(
            hsm_endpoint_map.HSMEndpointMapError,
            hsm_endpoint_map.resolve, "utimaco", [],
        )

    def test_resolve_allows_repeated_az_with_different_ports(self):
        self._set_entries([_entry()])
        result = hsm_endpoint_map.resolve(
            "utimaco",
            [
                {"availability_zone": "eu-de-1a", "port": 4009},
                {"availability_zone": "eu-de-1a", "port": 4010},
            ],
        )
        self.assertEqual(
            [
                {"host": "10.0.0.1", "port": 4009,
                 "availability_zone": "eu-de-1a", "order": 0},
                {"host": "10.0.0.1", "port": 4010,
                 "availability_zone": "eu-de-1a", "order": 1},
            ],
            result,
        )

    def test_resolve_rejects_duplicate_az_port_pair(self):
        self._set_entries([_entry()])
        self.assertRaises(
            hsm_endpoint_map.HSMEndpointMapError,
            hsm_endpoint_map.resolve, "utimaco",
            [
                {"availability_zone": "eu-de-1a", "port": 4009},
                {"availability_zone": "eu-de-1a", "port": 4009},
            ],
        )

    def test_resolve_rejects_unknown_vendor_az(self):
        self._set_entries([_entry()])
        self.assertRaises(
            hsm_endpoint_map.HSMEndpointMapError,
            hsm_endpoint_map.resolve, "utimaco",
            [{"availability_zone": "eu-de-9x", "port": 4009}],
        )

    def test_resolve_rejects_invalid_az(self):
        self._set_entries([_entry()])
        self.assertRaises(
            hsm_endpoint_map.HSMEndpointMapError,
            hsm_endpoint_map.resolve, "utimaco",
            [{"availability_zone": "", "port": 4009}],
        )
        self.assertRaises(
            hsm_endpoint_map.HSMEndpointMapError,
            hsm_endpoint_map.resolve, "utimaco",
            [{"availability_zone": None, "port": 4009}],
        )

    def test_resolve_rejects_invalid_port(self):
        self._set_entries([_entry()])
        for bad in (0, 65536, "4009", None):
            self.assertRaises(
                hsm_endpoint_map.HSMEndpointMapError,
                hsm_endpoint_map.resolve, "utimaco",
                [{"availability_zone": "eu-de-1a", "port": bad}],
            )

    def test_load_rejects_malformed_json(self):
        self._set_entries(["not-json"])
        self.assertRaises(
            hsm_endpoint_map.HSMEndpointMapConfigError,
            hsm_endpoint_map.resolve, "utimaco",
            [{"availability_zone": "eu-de-1a", "port": 4009}],
        )

    def test_load_rejects_missing_keys(self):
        self._set_entries([json.dumps({"vendor": "utimaco"})])
        self.assertRaises(
            hsm_endpoint_map.HSMEndpointMapConfigError,
            hsm_endpoint_map.resolve, "utimaco",
            [{"availability_zone": "eu-de-1a", "port": 4009}],
        )

    def test_load_rejects_unknown_keys(self):
        self._set_entries([
            json.dumps({
                "vendor": "utimaco",
                "availability_zone": "eu-de-1a",
                "host": "10.0.0.1",
                "extra": "nope",
            }),
        ])
        self.assertRaises(
            hsm_endpoint_map.HSMEndpointMapConfigError,
            hsm_endpoint_map.resolve, "utimaco",
            [{"availability_zone": "eu-de-1a", "port": 4009}],
        )

    def test_load_rejects_invalid_host(self):
        self._set_entries([_entry(host="")])
        self.assertRaises(
            hsm_endpoint_map.HSMEndpointMapConfigError,
            hsm_endpoint_map.resolve, "utimaco",
            [{"availability_zone": "eu-de-1a", "port": 4009}],
        )

    def test_load_rejects_duplicate_entry(self):
        self._set_entries([
            _entry(host="10.0.0.1"),
            _entry(host="10.0.0.2"),
        ])
        self.assertRaises(
            hsm_endpoint_map.HSMEndpointMapConfigError,
            hsm_endpoint_map.resolve, "utimaco", ["eu-de-1a"],
        )
