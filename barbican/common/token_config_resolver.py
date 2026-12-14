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

"""
Resolves a token-config `vendor_type` to its target `SecretStore` row.

A deployment is expected to have exactly one ACTIVE `SecretStore` whose
`crypto_plugin` name contains the vendor string (case-insensitive). The
resolver fails loudly if that is not the case, treating it as operator
misconfiguration rather than a user error.
"""

from barbican.common import utils
from barbican.model import models
from barbican.model import repositories

LOG = utils.getLogger(__name__)


class SecretStoreResolutionError(Exception):
    """No unique active SecretStore matches the requested vendor_type."""


def resolve_secret_store_for_vendor(vendor_type):
    """Return the unique ACTIVE SecretStore row for `vendor_type`.

    Match rule: `vendor_type` appears (case-insensitive) in the row's
    `crypto_plugin` name and the row's status is ACTIVE.

    Raises SecretStoreResolutionError when zero or multiple rows match.
    """
    needle = (vendor_type or "").lower()
    if not needle:
        raise SecretStoreResolutionError("vendor_type must be non-empty")

    repo = repositories.get_secret_stores_repository()
    matches = [
        store for store in repo.get_all()
        if store.status == models.States.ACTIVE
        and store.crypto_plugin
        and needle in store.crypto_plugin.lower()
    ]

    if not matches:
        raise SecretStoreResolutionError(
            f"no active SecretStore registered for vendor_type={vendor_type!r}"
        )
    if len(matches) > 1:
        names = ", ".join(sorted(m.name for m in matches))
        raise SecretStoreResolutionError(
            f"multiple active SecretStores match vendor_type="
            f"{vendor_type!r}: {names}"
        )
    return matches[0]
