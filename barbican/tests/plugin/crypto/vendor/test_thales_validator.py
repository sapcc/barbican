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

import argparse

from barbican.plugin.crypto.vendor import thales
from barbican.tests import utils


class WhenValidatingThalesArgs(utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.validator = thales.ThalesValidator()

    def test_rejects_when_no_identifier_present(self):
        args = argparse.Namespace(
            token_serial_number=None, slot_id=None, token_label=None,
        )
        self.assertRaises(ValueError, self.validator.validate_args, args)

    def test_accepts_any_identifier(self):
        for present in ("token_serial_number", "slot_id", "token_label"):
            kwargs = dict(
                token_serial_number=None, slot_id=None, token_label=None,
            )
            kwargs[present] = "x"
            self.validator.validate_args(argparse.Namespace(**kwargs))

    def test_build_metadata_is_none(self):
        self.assertIsNone(
            self.validator.build_metadata(argparse.Namespace(), [])
        )
