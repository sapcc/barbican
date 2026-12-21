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


class WhenAssertingSlotNotInUse(utils.BaseTestCase):

    def test_no_op_when_slot_id_is_none(self):
        with mock.patch(
            "barbican.common.token_config_service.repositories"
            ".get_project_token_config_repository"
        ) as get_repo:
            svc.assert_slot_not_in_use("utimaco", None, "proj-id")
            get_repo.assert_not_called()

    def test_no_conflict_when_repo_returns_none(self):
        with mock.patch(
            "barbican.common.token_config_service.repositories"
            ".get_project_token_config_repository"
        ) as get_repo:
            get_repo.return_value.get_by_vendor_slot.return_value = None
            svc.assert_slot_not_in_use("utimaco", 0, "proj-id")

    def test_no_conflict_when_same_project_owns_slot(self):
        existing = mock.Mock(project_id="proj-id")
        with mock.patch(
            "barbican.common.token_config_service.repositories"
            ".get_project_token_config_repository"
        ) as get_repo:
            get_repo.return_value.get_by_vendor_slot.return_value = existing
            svc.assert_slot_not_in_use("utimaco", 0, "proj-id")

    def test_raises_slot_in_use_for_different_project(self):
        existing = mock.Mock(project_id="other-proj")
        with mock.patch(
            "barbican.common.token_config_service.repositories"
            ".get_project_token_config_repository"
        ) as get_repo:
            get_repo.return_value.get_by_vendor_slot.return_value = existing
            self.assertRaises(
                svc.SlotInUse,
                svc.assert_slot_not_in_use, "utimaco", 0, "proj-id",
            )


class WhenPatchingTokenConfigPin(utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.tc = mock.Mock(id="tc-id", credentials=None)
        self.pin_secret = mock.Mock()
        self.project = mock.Mock(id="proj-id")
        self.new_pin = mock.Mock(id="new-pin")

        patchers = [
            mock.patch(
                "barbican.common.token_config_service.encrypt_pin_envelope",
                return_value={"v": 1},
            ),
            mock.patch(
                "barbican.common.token_config_service.rotate_pin_secret",
                return_value=self.new_pin,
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

    def test_updates_credentials_and_rotates_secret(self):
        tc, new_secret = svc.patch_token_config_pin(
            self.tc, self.pin_secret, "pw", "ext", self.project,
        )
        self.assertEqual({"v": 1}, tc.credentials)
        self.assertIs(self.new_pin, new_secret)

    def test_rollback_on_error(self):
        with mock.patch(
            "barbican.common.token_config_service.rotate_pin_secret",
            side_effect=RuntimeError("store down"),
        ), mock.patch(
            "barbican.common.token_config_service.repositories.rollback",
        ) as rollback:
            self.assertRaises(
                RuntimeError,
                svc.patch_token_config_pin,
                self.tc, self.pin_secret, "pw", "ext", self.project,
            )
            rollback.assert_called_once()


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
                svc.resolve_target_store, "utimaco",
            )


class WhenResolvingPinById(utils.BaseTestCase):

    def test_empty_id_rejected(self):
        self.assertRaises(
            svc.InvalidRequest, svc.resolve_pin_by_id,
            "", mock.Mock(external_id="proj"),
        )

    def test_unknown_id_rejected(self):
        with mock.patch(
            "barbican.common.token_config_service.repositories"
            ".get_secret_repository"
        ) as get_repo:
            get_repo.return_value.get.return_value = None
            self.assertRaises(
                svc.InvalidRequest, svc.resolve_pin_by_id,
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
            result = svc.resolve_pin_by_id(
                "some-uuid", mock.Mock(external_id="proj"),
            )
        self.assertEqual((secret, "pw"), result)


class WhenRunningVendorValidation(utils.BaseTestCase):

    def test_unknown_vendor(self):
        self.assertRaises(
            svc.InvalidRequest, svc.run_vendor_validation,
            {"vendor_type": "bogus", "mkek_label": "m",
             "hmac_label": "h", "slot_id": 0},
            [], "pw",
        )

    def test_validator_exception_wrapped(self):
        validator = mock.Mock()
        validator.validate_keys.side_effect = RuntimeError("hsm down")
        with mock.patch.dict(
            svc.vendor_pkg.VALIDATORS, {"utimaco": validator},
        ):
            self.assertRaises(
                svc.HSMValidationFailed, svc.run_vendor_validation,
                {"vendor_type": "utimaco", "mkek_label": "m",
                 "hmac_label": "h", "slot_id": 0},
                [], "pw",
            )


class WhenEncryptingPinEnvelope(utils.BaseTestCase):

    def test_wraps_load_error(self):
        with mock.patch(
            "barbican.common.token_config_service.hsm_config_key"
            ".load_config_key", side_effect=OSError("missing"),
        ):
            self.assertRaises(
                svc.ConfigKeyUnavailable,
                svc.encrypt_pin_envelope, "pw",
            )


class WhenCreatingTokenConfig(utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.project = mock.Mock(id="proj-id")
        self.fields = {
            "vendor_type": "utimaco",
            "mkek_label": "m",
            "hmac_label": "h",
            "slot_id": 0,
        }
        self.endpoints = [{"host": "h", "port": 4009,
                           "availability_zone": "az", "order": 0}]
        self.target_store = mock.Mock(id="store-id", name="s")
        self.pin_secret = mock.Mock()

        self.tc_repo = mock.Mock()
        self.tc_repo.get_by_project_id.return_value = None
        self.tc_repo.get_by_vendor_slot.return_value = None
        self.tc_repo.create_from.side_effect = lambda o: o

        self.pss_repo = mock.Mock()

        self.new_pin = mock.Mock(id="new-pin")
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
                "barbican.common.token_config_service.encrypt_pin_envelope",
                return_value={"v": 1},
            ),
            mock.patch(
                "barbican.common.token_config_service.run_vendor_validation",
                return_value=mock.Mock(
                    build_metadata=mock.Mock(return_value=None),
                ),
            ),
            mock.patch(
                "barbican.common.token_config_service.rotate_pin_secret",
                return_value=self.new_pin,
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
        row, pin = svc.create_token_config(
            project=self.project,
            fields=self.fields,
            endpoints=self.endpoints,
            pin_secret=self.pin_secret,
            pin_plaintext="pw",
            target_store=self.target_store,
            external_project_id="ext",
        )
        self.assertIs(self.new_pin, pin)
        self.assertEqual("utimaco", row.vendor_type)
        self.pss_repo.create_or_update_for_project.assert_called_once_with(
            "proj-id", "store-id",
        )

    def test_rejects_existing(self):
        self.tc_repo.get_by_project_id.return_value = mock.Mock()
        self.assertRaises(
            svc.AlreadyExists, svc.create_token_config,
            project=self.project, fields=self.fields,
            endpoints=self.endpoints, pin_secret=self.pin_secret,
            pin_plaintext="pw", target_store=self.target_store,
            external_project_id="ext",
        )

    def test_rejects_slot_in_use_by_another_project(self):
        other_tc = mock.Mock(project_id="other-proj")
        with mock.patch(
            "barbican.common.token_config_service.repositories"
            ".get_project_token_config_repository"
        ) as get_repo:
            tc_repo = mock.Mock()
            tc_repo.get_by_project_id.return_value = None
            tc_repo.get_by_vendor_slot.return_value = other_tc
            get_repo.return_value = tc_repo
            self.assertRaises(
                svc.SlotInUse, svc.create_token_config,
                project=self.project, fields=self.fields,
                endpoints=self.endpoints, pin_secret=self.pin_secret,
                pin_plaintext="pw", target_store=self.target_store,
                external_project_id="ext",
            )

    def test_constraint_race_becomes_already_exists(self):
        self.tc_repo.create_from.side_effect = exception.ConstraintCheck(
            error="race",
        )
        self.assertRaises(
            svc.AlreadyExists, svc.create_token_config,
            project=self.project, fields=self.fields,
            endpoints=self.endpoints, pin_secret=self.pin_secret,
            pin_plaintext="pw", target_store=self.target_store,
            external_project_id="ext",
        )

    def test_skip_hsm_checks_bypasses_validation(self):
        with mock.patch.dict(
            svc.vendor_pkg.VALIDATORS, {"utimaco": mock.Mock()},
        ):
            svc.create_token_config(
                project=self.project, fields=self.fields,
                endpoints=self.endpoints, pin_secret=self.pin_secret,
                pin_plaintext="pw", target_store=self.target_store,
                external_project_id="ext",
                skip_hsm_checks=True,
            )
