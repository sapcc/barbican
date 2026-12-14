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

from unittest import mock

from barbican.common import token_config_resolver as tcr
from barbican.model import models
from barbican.tests import utils as test_utils


def _store(name, crypto_plugin, status=models.States.ACTIVE):
    s = mock.Mock()
    s.name = name
    s.crypto_plugin = crypto_plugin
    s.status = status
    return s


class WhenResolvingSecretStoreForVendor(test_utils.BaseTestCase):

    def _patch_stores(self, stores):
        patcher = mock.patch(
            "barbican.common.token_config_resolver.repositories"
            ".get_secret_stores_repository"
        )
        get_repo = patcher.start()
        self.addCleanup(patcher.stop)
        get_repo.return_value.get_all.return_value = stores

    def test_single_active_match(self):
        s = _store("Utimaco HSM 1", "utimaco_hsm_crypto")
        self._patch_stores([
            _store("Thales HSM", "thales_hsm_crypto"),
            s,
            _store("Software Only Crypto", "simple_crypto"),
        ])
        result = tcr.resolve_secret_store_for_vendor("utimaco")
        self.assertIs(s, result)

    def test_match_is_case_insensitive(self):
        s = _store("Utimaco HSM 1", "UTIMACO_HSM_CRYPTO")
        self._patch_stores([s])
        result = tcr.resolve_secret_store_for_vendor("Utimaco")
        self.assertIs(s, result)

    def test_ignores_inactive_stores(self):
        self._patch_stores([
            _store("Utimaco HSM Old", "utimaco_hsm_crypto",
                   status="PENDING_DELETE"),
            _store("Thales HSM", "thales_hsm_crypto"),
        ])
        self.assertRaises(
            tcr.SecretStoreResolutionError,
            tcr.resolve_secret_store_for_vendor, "utimaco",
        )

    def test_ignores_rows_with_null_crypto_plugin(self):
        self._patch_stores([
            _store("Castellan", None),
            _store("Utimaco HSM 1", "utimaco_hsm_crypto"),
        ])
        result = tcr.resolve_secret_store_for_vendor("utimaco")
        self.assertEqual("Utimaco HSM 1", result.name)

    def test_no_match_raises(self):
        self._patch_stores([
            _store("Thales HSM", "thales_hsm_crypto"),
        ])
        self.assertRaises(
            tcr.SecretStoreResolutionError,
            tcr.resolve_secret_store_for_vendor, "utimaco",
        )

    def test_multiple_matches_raise(self):
        self._patch_stores([
            _store("Utimaco HSM 1", "utimaco_hsm_crypto"),
            _store("Utimaco HSM 2", "utimaco_hsm_crypto_2"),
        ])
        self.assertRaises(
            tcr.SecretStoreResolutionError,
            tcr.resolve_secret_store_for_vendor, "utimaco",
        )

    def test_empty_vendor_raises(self):
        self._patch_stores([
            _store("Utimaco HSM 1", "utimaco_hsm_crypto"),
        ])
        self.assertRaises(
            tcr.SecretStoreResolutionError,
            tcr.resolve_secret_store_for_vendor, "",
        )
        self.assertRaises(
            tcr.SecretStoreResolutionError,
            tcr.resolve_secret_store_for_vendor, None,
        )
