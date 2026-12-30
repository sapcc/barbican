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

from barbican.common import utils
from barbican.plugin.crypto.vendor import base

LOG = utils.getLogger(__name__)


class ThalesValidator(base.VendorValidator):

    def validate_args(self, args):
        if not any([
            getattr(args, "token_serial_number", None),
            getattr(args, "slot_id", None),
            getattr(args, "token_label", None),
        ]):
            raise ValueError(
                "Thales onboarding requires at least one "
                "--token-serial-number, --slot-id, or --token-label"
            )
