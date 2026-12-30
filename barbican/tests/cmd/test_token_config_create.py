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
      * parses endpoints into the API-shaped dict,
      * resolves the project,
      * calls svc.create_token_config with the request body.
    """

    def setUp(self):
        super().setUp()

        self.useFixture(fixtures.MockPatchObject(
            token_config_create, "_setup_database"))

        self.project = mock.Mock(id="project-uuid", external_id="proj")
        self.useFixture(fixtures.MockPatchObject(
            token_config_create.resources, "get_or_create_project",
            return_value=self.project))

        self.target_store = mock.Mock(id="store-uuid", name="Utimaco HSM")
        self.token_config = mock.Mock(id="tc-uuid")
        self.useFixture(fixtures.MockPatchObject(
            token_config_create.svc, "create_token_config",
            return_value=(self.token_config, self.target_store)))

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
            cluster_mode="loadbalance",
            debug=False,
        )
        base.update(overrides)
        return argparse.Namespace(**base)


class WhenCreatingTokenConfig(BaseFlowTest):

    def test_delegates_to_service(self):
        token_config_create.create_token_config(self._args())

        token_config_create.svc.create_token_config.assert_called_once()
        call = token_config_create.svc.create_token_config.call_args
        self.assertIs(self.project, call.args[0])
        data = call.args[1]
        self.assertEqual("utimaco", data["vendor_type"])
        self.assertEqual("mkek", data["mkek_label"])
        self.assertEqual("hmac", data["hmac_label"])
        self.assertEqual(0, data["slot_id"])
        self.assertEqual("pin-uuid", data["pin_secret_ref"])
        self.assertEqual(
            [{"availability_zone": "eu-de-1a", "port": 4009}],
            data["endpoints"],
        )
        self.assertEqual("proj", call.args[2])

    def test_rejects_missing_required_arg(self):
        self.assertRaises(
            ValueError,
            token_config_create.create_token_config,
            self._args(mkek_label=None),
        )

    def test_accepts_missing_slot_id(self):
        token_config_create.create_token_config(self._args(slot_id=None))
        data = token_config_create.svc.create_token_config.call_args.args[1]
        self.assertEqual(0, data["slot_id"])
