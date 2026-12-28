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

from barbican.common import exception
from barbican.common import token_config_service as svc
from barbican.tests import utils


class WhenGettingTokenConfig(utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.tc = mock.Mock(id="tc-id")
        self.project = mock.Mock(id="proj-id", external_id="ext")
        self.store = mock.Mock(id="store-id")
        self.tc_repo = mock.Mock()
        self.tc_repo.get_by_project_id.return_value = self.tc

        patchers = [
            mock.patch(
                "barbican.common.token_config_service.repositories"
                ".get_project_token_config_repository",
                return_value=self.tc_repo,
            ),
            mock.patch(
                "barbican.common.token_config_service.get_preferred_store",
                return_value=self.store,
            ),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)

    def test_returns_tc_and_store(self):
        tc, store = svc.get_token_config(self.project, "ext")
        self.assertIs(self.tc, tc)
        self.assertIs(self.store, store)

    def test_missing_tc_raises(self):
        self.tc_repo.get_by_project_id.return_value = None
        self.assertRaises(
            svc.TokenConfigNotFound,
            svc.get_token_config, self.project, "ext",
        )

    def test_missing_store_is_tolerated(self):
        with mock.patch(
            "barbican.common.token_config_service.get_preferred_store",
            return_value=None,
        ):
            tc, store = svc.get_token_config(self.project, "ext")
        self.assertIs(self.tc, tc)
        self.assertIsNone(store)


class WhenPatchingTokenConfig(utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.tc = mock.Mock(
            id="tc-id",
            credentials={"old": 1},
            vendor_type="utimaco",
            mkek_label="m",
            hmac_label="h",
            slot_id="0",
            token_label=None,
            token_serial_number=None,
            cluster_mode="loadbalance",
            endpoints=[{"host": "h", "port": 4009,
                        "availability_zone": "az", "order": 0}],
        )
        self.project = mock.Mock(id="proj-id", external_id="ext")
        self.pin_secret = mock.Mock(id="pin-id")
        self.store = mock.Mock(id="store-id")
        self.new_store = mock.Mock(id="new-store-id")

        self.tc_repo = mock.Mock()
        self.tc_repo.get_by_project_id.return_value = self.tc
        self.pss_repo = mock.Mock()

        self.validator = mock.Mock(
            build_metadata=mock.Mock(return_value=None),
        )

        patchers = [
            mock.patch(
                "barbican.common.token_config_service.repositories"
                ".get_project_token_config_repository",
                return_value=self.tc_repo,
            ),
            mock.patch(
                "barbican.common.token_config_service.repositories"
                ".get_project_secret_store_repository",
                return_value=self.pss_repo,
            ),
            mock.patch(
                "barbican.common.token_config_service._encrypt_pin_envelope",
                return_value={"v": 2},
            ),
            mock.patch(
                "barbican.common.token_config_service._resolve_pin_by_id",
                return_value=(self.pin_secret, "pw"),
            ),
            mock.patch(
                "barbican.common.token_config_service.get_preferred_store",
                return_value=self.store,
            ),
            mock.patch(
                "barbican.common.token_config_service._resolve_target_store",
                return_value=self.new_store,
            ),
            mock.patch(
                "barbican.common.token_config_service._run_vendor_validation",
                return_value=self.validator,
            ),
            mock.patch(
                "barbican.common.token_config_service.hsm_endpoint_map"
                ".resolve",
                return_value=[{"host": "h2", "port": 4010,
                               "availability_zone": "az2", "order": 0}],
            ),
            mock.patch.dict(
                svc.vendor_pkg.VALIDATORS, {"utimaco": self.validator},
            ),
            mock.patch(
                "barbican.common.token_config_service.repositories.commit",
            ),
            mock.patch(
                "barbican.common.token_config_service.repositories.rollback",
            ),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)

    def test_pin_secret_ref_re_encrypts(self):
        tc, store = svc.patch_token_config(
            self.project, {"pin_secret_ref": "pin-id"}, "ext",
        )
        self.assertEqual({"v": 2}, tc.credentials)
        self.assertIs(self.store, store)

    def test_label_update_does_not_re_encrypt(self):
        tc, _ = svc.patch_token_config(
            self.project, {"mkek_label": "new-m"}, "ext",
        )
        self.assertEqual({"old": 1}, tc.credentials)  # untouched
        self.assertEqual("new-m", tc.mkek_label)

    def test_endpoints_replaced(self):
        tc, _ = svc.patch_token_config(
            self.project,
            {"endpoints": [{"availability_zone": "az2", "port": 4010}]},
            "ext",
        )
        self.assertEqual(
            [{"host": "h2", "port": 4010,
              "availability_zone": "az2", "order": 0}],
            tc.endpoints,
        )

    def test_same_vendor_in_patch_does_not_flip_store(self):
        tc, store = svc.patch_token_config(
            self.project, {"vendor_type": "utimaco"}, "ext",
        )
        self.pss_repo.create_or_update_for_project.assert_not_called()
        self.assertIs(self.store, store)

    def test_label_only_patch_does_not_rebuild_metadata(self):
        svc.patch_token_config(
            self.project, {"pin_secret_ref": "pin-id"}, "ext",
        )
        self.validator.build_metadata.assert_not_called()

    def test_vendor_shaped_patch_rebuilds_metadata(self):
        svc.patch_token_config(
            self.project, {"slot_id": 7}, "ext",
        )
        self.validator.build_metadata.assert_called_once()

    def test_missing_tc_raises(self):
        self.tc_repo.get_by_project_id.return_value = None
        self.assertRaises(
            svc.TokenConfigNotFound,
            svc.patch_token_config,
            self.project, {"pin_secret_ref": "pin-id"}, "ext",
        )

    def test_rollback_on_error(self):
        with mock.patch(
            "barbican.common.token_config_service.repositories.commit",
            side_effect=RuntimeError("db down"),
        ), mock.patch(
            "barbican.common.token_config_service.repositories.rollback",
        ) as rollback:
            self.assertRaises(
                RuntimeError,
                svc.patch_token_config,
                self.project, {"pin_secret_ref": "pin-id"}, "ext",
            )
            rollback.assert_called_once()

    def test_missing_preferred_store_raises(self):
        with mock.patch(
            "barbican.common.token_config_service.get_preferred_store",
            return_value=None,
        ):
            self.assertRaises(
                svc.TargetStoreUnavailable,
                svc.patch_token_config,
                self.project, {"pin_secret_ref": "pin-id"}, "ext",
            )


class WhenAssertingEndpointSlotConflict(utils.BaseTestCase):

    def _row(self, project_id, endpoints, slot_id=None, deleted=False):
        row = mock.Mock(
            project_id=project_id,
            endpoints=endpoints,
            slot_id=slot_id,
            deleted=deleted,
        )
        return row

    def _patch_repo(self, rows):
        repo = mock.Mock()
        repo.get_all_active.return_value = rows
        return mock.patch(
            "barbican.common.token_config_service.repositories"
            ".get_project_token_config_repository",
            return_value=repo,
        )

    def test_no_rows_passes(self):
        with self._patch_repo([]):
            svc.assert_no_endpoint_slot_conflict(
                [{"host": "h", "port": 3001, "order": 0}], "1",
            )

    def test_same_port_different_slot_passes(self):
        other = self._row(
            "other", [{"host": "h", "port": 3001, "order": 0}], slot_id="2",
        )
        with self._patch_repo([other]):
            svc.assert_no_endpoint_slot_conflict(
                [{"host": "h", "port": 3001, "order": 0}], "1",
            )

    def test_same_port_same_slot_conflicts(self):
        other = self._row(
            "other", [{"host": "h", "port": 3001, "order": 0}], slot_id="1",
        )
        with self._patch_repo([other]):
            self.assertRaises(
                svc.EndpointSlotConflict,
                svc.assert_no_endpoint_slot_conflict,
                [{"host": "h", "port": 3001, "order": 0}], "1",
            )

    def test_different_port_same_slot_passes(self):
        other = self._row(
            "other", [{"host": "h", "port": 4000, "order": 0}], slot_id="1",
        )
        with self._patch_repo([other]):
            svc.assert_no_endpoint_slot_conflict(
                [{"host": "h", "port": 3001, "order": 0}], "1",
            )

    def test_null_slot_treated_consistently(self):
        other = self._row(
            "other", [{"host": "h", "port": 3001, "order": 0}], slot_id=None,
        )
        with self._patch_repo([other]):
            self.assertRaises(
                svc.EndpointSlotConflict,
                svc.assert_no_endpoint_slot_conflict,
                [{"host": "h", "port": 3001, "order": 0}], None,
            )

    def test_own_project_row_ignored(self):
        own = self._row(
            "self", [{"host": "h", "port": 3001, "order": 0}], slot_id="1",
        )
        with self._patch_repo([own]):
            svc.assert_no_endpoint_slot_conflict(
                [{"host": "h", "port": 3001, "order": 0}], "1",
                project_id="self",
            )

    def test_slot_id_coerced_to_string(self):
        other = self._row(
            "other", [{"host": "h", "port": 3001, "order": 0}], slot_id="1",
        )
        with self._patch_repo([other]):
            self.assertRaises(
                svc.EndpointSlotConflict,
                svc.assert_no_endpoint_slot_conflict,
                [{"host": "h", "port": 3001, "order": 0}], 1,
            )


class WhenRotatingPinSecret(utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.old_secret = mock.Mock(
            name="pin-name",
            secret_type="opaque",
            algorithm="aes",
            bit_length=256,
            mode="cbc",
            creator_id="user-123",
            expiration=None,
        )
        # Mock.name is reserved; set explicitly.
        self.old_secret.name = "pin-name"
        self.project = mock.Mock(id="proj-id")

    def test_preserves_fields_from_old_secret(self):
        stored = mock.Mock(id="new-id")
        with mock.patch(
            "barbican.common.token_config_service.plugin_res.store_secret",
            return_value=(stored, None),
        ) as store, mock.patch(
            "barbican.common.token_config_service.plugin_res.delete_secret",
        ) as delete:
            result = svc.rotate_pin_secret(
                self.old_secret, "pw", "ext-proj", self.project,
            )

        self.assertIs(stored, result)
        delete.assert_called_once_with(self.old_secret, "ext-proj")
        template = store.call_args.kwargs["secret_model"]
        self.assertEqual("pin-name", template.name)
        self.assertEqual("opaque", template.secret_type)
        self.assertEqual("aes", template.algorithm)
        self.assertEqual(256, template.bit_length)
        self.assertEqual("cbc", template.mode)
        self.assertEqual("user-123", template.creator_id)
        self.assertIsNone(template.expiration)

    def test_preserves_expiration_when_set(self):
        import datetime
        exp = datetime.datetime(2030, 1, 2, 3, 4, 5)
        self.old_secret.expiration = exp
        with mock.patch(
            "barbican.common.token_config_service.plugin_res.store_secret",
            return_value=(mock.Mock(), None),
        ) as store, mock.patch(
            "barbican.common.token_config_service.plugin_res.delete_secret",
        ):
            svc.rotate_pin_secret(
                self.old_secret, "pw", "ext-proj", self.project,
            )
        template = store.call_args.kwargs["secret_model"]
        self.assertEqual(exp, template.expiration)


class WhenResolvingTargetStore(utils.BaseTestCase):

    def test_wraps_resolver_error(self):
        with mock.patch(
            "barbican.common.token_config_service"
            ".secret_store_resolver.resolve_secret_store_for_vendor",
            side_effect=svc.secret_store_resolver
            .SecretStoreResolutionError("nope"),
        ):
            self.assertRaises(
                svc.TargetStoreUnavailable,
                svc._resolve_target_store, "utimaco",
            )


class WhenResolvingPinById(utils.BaseTestCase):

    def test_empty_id_rejected(self):
        self.assertRaises(
            svc.PinSecretNotFound, svc._resolve_pin_by_id,
            "", mock.Mock(external_id="proj"),
        )

    def test_unknown_id_rejected(self):
        with mock.patch(
            "barbican.common.token_config_service.repositories"
            ".get_secret_repository"
        ) as get_repo:
            get_repo.return_value.get.return_value = None
            self.assertRaises(
                svc.PinSecretNotFound, svc._resolve_pin_by_id,
                "some-uuid", mock.Mock(external_id="proj"),
            )

    def test_returns_secret_and_plaintext(self):
        secret = mock.Mock()
        with mock.patch(
            "barbican.common.token_config_service.repositories"
            ".get_secret_repository"
        ) as get_repo, mock.patch(
            "barbican.common.token_config_service.plugin_res.get_secret",
            return_value=b"pw",
        ):
            get_repo.return_value.get.return_value = secret
            result = svc._resolve_pin_by_id(
                "some-uuid", mock.Mock(external_id="proj"),
            )
        self.assertEqual((secret, "pw"), result)

    def test_non_utf8_payload_raises_pin_secret_not_found(self):
        with mock.patch(
            "barbican.common.token_config_service.repositories"
            ".get_secret_repository"
        ) as get_repo, mock.patch(
            "barbican.common.token_config_service.plugin_res.get_secret",
            return_value=b"\xff\xfe\xfd",
        ):
            get_repo.return_value.get.return_value = mock.Mock()
            self.assertRaises(
                svc.PinSecretNotFound, svc._resolve_pin_by_id,
                "some-uuid", mock.Mock(external_id="proj"),
            )


class WhenRunningVendorValidation(utils.BaseTestCase):

    def test_unknown_vendor(self):
        self.assertRaises(
            svc.UnsupportedVendor, svc._run_vendor_validation,
            svc._VendorArgs({"vendor_type": "bogus", "mkek_label": "m",
                             "hmac_label": "h", "slot_id": 0}),
        )

    def test_validator_exception_wrapped(self):
        validator = mock.Mock()
        validator.validate_args.side_effect = RuntimeError("bad args")
        with mock.patch.dict(
            svc.vendor_pkg.VALIDATORS, {"utimaco": validator},
        ):
            self.assertRaises(
                svc.BadVendorArgs, svc._run_vendor_validation,
                svc._VendorArgs({"vendor_type": "utimaco", "mkek_label": "m",
                                 "hmac_label": "h", "slot_id": 0}),
            )


class WhenEncryptingPinEnvelope(utils.BaseTestCase):

    def test_wraps_load_error(self):
        with mock.patch(
            "barbican.common.token_config_service.hsm_config_key"
            ".load_config_key",
            side_effect=svc.hsm_config_key.HSMConfigKeyError("missing"),
        ):
            self.assertRaises(
                svc.ConfigKeyUnavailable,
                svc._encrypt_pin_envelope, "pw",
            )

    def test_other_errors_propagate(self):
        with mock.patch(
            "barbican.common.token_config_service.hsm_config_key"
            ".load_config_key",
            side_effect=MemoryError("oom"),
        ):
            self.assertRaises(
                MemoryError,
                svc._encrypt_pin_envelope, "pw",
            )


class WhenCreatingTokenConfig(utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.project = mock.Mock(id="proj-id")
        self.data = {
            "vendor_type": "utimaco",
            "mkek_label": "m",
            "hmac_label": "h",
            "slot_id": 0,
            "pin_secret_ref": "pin-id",
            "endpoints": [{"availability_zone": "az", "port": 4009}],
        }
        self.target_store = mock.Mock(id="store-id", name="s")
        self.pin_secret = mock.Mock(id="pin-id")

        self.tc_repo = mock.Mock()
        self.tc_repo.get_by_project_id.return_value = None
        self.tc_repo.get_all_active.return_value = []
        self.tc_repo.create_from.side_effect = lambda o: o

        self.pss_repo = mock.Mock()

        patchers = [
            mock.patch(
                "barbican.common.token_config_service.repositories"
                ".get_project_token_config_repository",
                return_value=self.tc_repo,
            ),
            mock.patch(
                "barbican.common.token_config_service.repositories"
                ".get_project_secret_store_repository",
                return_value=self.pss_repo,
            ),
            mock.patch(
                "barbican.common.token_config_service.hsm_endpoint_map"
                ".resolve",
                return_value=[{"host": "h", "port": 4009,
                               "availability_zone": "az", "order": 0}],
            ),
            mock.patch(
                "barbican.common.token_config_service._resolve_target_store",
                return_value=self.target_store,
            ),
            mock.patch(
                "barbican.common.token_config_service._resolve_pin_by_id",
                return_value=(self.pin_secret, "pw"),
            ),
            mock.patch(
                "barbican.common.token_config_service._encrypt_pin_envelope",
                return_value={"v": 1},
            ),
            mock.patch(
                "barbican.common.token_config_service._run_vendor_validation",
                return_value=mock.Mock(
                    build_metadata=mock.Mock(return_value=None),
                ),
            ),
            mock.patch(
                "barbican.common.token_config_service.repositories.commit",
            ),
            mock.patch(
                "barbican.common.token_config_service.repositories.rollback",
            ),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)

    def test_happy_path(self):
        row, store = svc.create_token_config(
            self.project, self.data, "ext",
        )
        self.assertIs(self.target_store, store)
        self.assertEqual("utimaco", row.vendor_type)
        self.pss_repo.create_or_update_for_project.assert_called_once_with(
            "proj-id", "store-id",
        )

    def test_rejects_existing(self):
        self.tc_repo.get_by_project_id.return_value = mock.Mock()
        self.assertRaises(
            svc.AlreadyExists, svc.create_token_config,
            self.project, self.data, "ext",
        )

    def test_constraint_race_becomes_already_exists(self):
        self.tc_repo.create_from.side_effect = exception.ConstraintCheck(
            error="race",
        )
        self.assertRaises(
            svc.AlreadyExists, svc.create_token_config,
            self.project, self.data, "ext",
        )

    def test_endpoint_map_misconfigured_wrapped(self):
        with mock.patch(
            "barbican.common.token_config_service.hsm_endpoint_map.resolve",
            side_effect=svc.hsm_endpoint_map.HSMEndpointMapConfigError(
                "bad config",
            ),
        ):
            self.assertRaises(
                svc.EndpointMapMisconfigured, svc.create_token_config,
                self.project, self.data, "ext",
            )

    def test_endpoint_map_user_error_wrapped(self):
        with mock.patch(
            "barbican.common.token_config_service.hsm_endpoint_map.resolve",
            side_effect=svc.hsm_endpoint_map.HSMEndpointMapError("bad az"),
        ):
            self.assertRaises(
                svc.BadEndpoints, svc.create_token_config,
                self.project, self.data, "ext",
            )
