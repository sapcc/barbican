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
from unittest import mock

import fixtures

from barbican.cmd import token_config_create
from barbican.tests import utils

TEST_PIN = "sup3r-secret-pin"


class WhenParsingEndpoints(utils.BaseTestCase):

    def test_parses_valid_pair(self):
        self.assertEqual(
            token_config_create._parse_endpoint(
                "availability_zone=eu-de-1a,port=4009"
            ),
            {"availability_zone": "eu-de-1a", "port": 4009},
        )

    def test_rejects_missing_key(self):
        self.assertRaises(
            ValueError,
            token_config_create._parse_endpoint,
            "availability_zone=eu-de-1a",
        )

    def test_rejects_unknown_key(self):
        self.assertRaises(
            ValueError,
            token_config_create._parse_endpoint,
            "availability_zone=eu-de-1a,port=4009,foo=bar",
        )

    def test_rejects_empty_value(self):
        self.assertRaises(
            ValueError,
            token_config_create._parse_endpoint,
            "availability_zone=,port=4009",
        )

    def test_rejects_non_integer_port(self):
        self.assertRaises(
            ValueError,
            token_config_create._parse_endpoint,
            "availability_zone=eu-de-1a,port=nope",
        )

    def test_rejects_out_of_range_port(self):
        for bad in ("0", "65536"):
            self.assertRaises(
                ValueError,
                token_config_create._parse_endpoint,
                f"availability_zone=eu-de-1a,port={bad}",
            )

    def test_rejects_empty_list(self):
        args = argparse.Namespace(endpoint=[])
        self.assertRaises(
            ValueError, token_config_create._parse_endpoints, args,
        )


class BaseFlowTest(utils.BaseTestCase):
    """CLI adapter tests over token_config_service.

    The CLI is a thin adapter over token_config_service, so we mock the
    service at the module boundary and only verify that the CLI:
      * parses + resolves endpoints into the API-shaped dict,
      * auto-detects the target secret store by vendor,
      * resolves the PIN via the shared service helper,
      * calls svc.create_token_config with the right fields.
    """

    def setUp(self):
        super().setUp()

        self.useFixture(fixtures.MockPatchObject(
            token_config_create, "_setup_database"))

        self.project = mock.Mock(id="project-uuid", external_id="proj")
        self.useFixture(fixtures.MockPatchObject(
            token_config_create.resources, "get_or_create_project",
            return_value=self.project))

        # hsm_endpoint_map.resolve gets the list of AZs and returns
        # resolve now returns the full persist shape.
        self.useFixture(fixtures.MockPatchObject(
            token_config_create.hsm_endpoint_map, "resolve",
            return_value=[
                {"host": "10.0.0.1", "port": 4009, "order": 0},
            ]))

        self.target_store = mock.Mock(id="store-uuid", name="Utimaco HSM")
        self.useFixture(fixtures.MockPatchObject(
            token_config_create.svc, "resolve_target_store",
            return_value=self.target_store))

        self.pin_secret = mock.Mock(id="old-pin")
        self.useFixture(fixtures.MockPatchObject(
            token_config_create.svc, "resolve_pin_by_id",
            return_value=(self.pin_secret, TEST_PIN)))

        self.token_config = mock.Mock(id="tc-uuid")
        self.new_pin = mock.Mock(id="new-pin")
        self.useFixture(fixtures.MockPatchObject(
            token_config_create.svc, "create_token_config",
            return_value=(self.token_config, self.new_pin)))

    def _args(self, **overrides):
        base = dict(
            vendor_type="utimaco",
            external_project_id="proj",
            endpoint=["availability_zone=eu-de-1a,port=4009"],
            token_label=None,
            slot_id=0,
            pin_secret_ref="pin-uuid",
            token_serial_number=None,
            mkek_label="mkek",
            hmac_label="hmac",
            config_key_path=None,
            skip_hsm_checks=False,
            cluster_mode="loadbalance",
            debug=False,
        )
        base.update(overrides)
        return argparse.Namespace(**base)


class WhenCreatingTokenConfig(BaseFlowTest):

    def test_delegates_to_service(self):
        token_config_create.create_token_config(self._args())

        token_config_create.svc.create_token_config.assert_called_once()
        call = token_config_create.svc.create_token_config.call_args.kwargs
        self.assertIs(self.project, call["project"])
        self.assertIs(self.pin_secret, call["pin_secret"])
        self.assertEqual(TEST_PIN, call["pin_plaintext"])
        self.assertIs(self.target_store, call["target_store"])
        self.assertEqual("proj", call["external_project_id"])
        self.assertEqual(
            {
                "vendor_type": "utimaco",
                "mkek_label": "mkek",
                "hmac_label": "hmac",
                "slot_id": 0,
                "token_label": None,
                "token_serial_number": None,
                "cluster_mode": "loadbalance",
            },
            call["fields"],
        )
        self.assertEqual(
            [{"host": "10.0.0.1", "port": 4009, "order": 0}],
            call["endpoints"],
        )

    def test_rejects_missing_required_arg(self):
        self.assertRaises(
            ValueError,
            token_config_create.create_token_config,
            self._args(mkek_label=None),
        )

    def test_rejects_missing_slot_id(self):
        self.assertRaises(
            ValueError,
            token_config_create.create_token_config,
            self._args(slot_id=None),
        )

    def test_passes_skip_hsm_checks_through(self):
        token_config_create.create_token_config(
            self._args(skip_hsm_checks=True)
        )
        self.assertIs(
            True,
            token_config_create.svc.create_token_config.call_args
            .kwargs["skip_hsm_checks"],
        )
