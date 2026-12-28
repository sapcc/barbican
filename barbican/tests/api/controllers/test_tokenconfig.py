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

from webob import exc

from barbican.api.controllers import tokenconfig
from barbican.common import token_config_service as svc
from barbican.tests import utils


def _tc(**overrides):
    tc = mock.Mock()
    tc.id = "tc-id"
    tc.project_id = "proj-id"
    tc.vendor_type = "utimaco"
    tc.endpoints = [{"host": "h", "port": 4009,
                     "availability_zone": "az", "order": 0}]
    tc.mkek_label = "m"
    tc.hmac_label = "h"
    tc.slot_id = "0"
    tc.token_label = None
    tc.token_serial_number = None
    tc.cluster_mode = "loadbalance"
    for k, v in overrides.items():
        setattr(tc, k, v)
    return tc


class WhenSerializing(utils.BaseTestCase):

    def test_tenant_shape_and_external_project_id(self):
        project = mock.Mock(external_id="ext-proj")
        store = mock.Mock(id="store-id")
        body = tokenconfig._serialize(
            _tc(), project, store, "pin-uuid",
        )
        self.assertEqual(
            [{"availability_zone": "az", "port": 4009}],
            body["endpoints"],
        )
        self.assertEqual("ext-proj", body["project_id"])
        self.assertEqual("store-id", body["secret_store_id"])
        self.assertEqual("pin-uuid", body["pin_secret_ref"])

    def test_omits_pin_secret_ref_when_absent(self):
        project = mock.Mock(external_id="ext-proj")
        store = mock.Mock(id="store-id")
        body = tokenconfig._serialize(_tc(), project, store)
        self.assertNotIn("pin_secret_ref", body)
        self.assertEqual("store-id", body["secret_store_id"])

    def test_secret_store_id_none_when_store_missing(self):
        project = mock.Mock(external_id="ext-proj")
        body = tokenconfig._serialize(_tc(), project, None)
        self.assertIsNone(body["secret_store_id"])

    def test_slot_id_serialized_as_int(self):
        project = mock.Mock(external_id="ext-proj")
        store = mock.Mock(id="store-id")
        body = tokenconfig._serialize(_tc(slot_id=0), project, store)
        self.assertEqual(0, body["slot_id"])

    def test_slot_id_none_preserved(self):
        project = mock.Mock(external_id="ext-proj")
        store = mock.Mock(id="store-id")
        body = tokenconfig._serialize(_tc(slot_id=None), project, store)
        self.assertIsNone(body["slot_id"])


class WhenAbortingServiceError(utils.BaseTestCase):

    def _assert_abort(self, status, exc_obj):
        with mock.patch(
            "barbican.api.controllers.tokenconfig.pecan.abort",
            side_effect=exc.HTTPError("abort"),
        ) as abort:
            self.assertRaises(
                exc.HTTPError,
                tokenconfig._abort_service_error, exc_obj,
            )
            self.assertEqual(status, abort.call_args.args[0])

    def test_already_exists_409(self):
        self._assert_abort(409, svc.AlreadyExists("x"))

    def test_slot_in_use_409(self):
        self._assert_abort(409, svc.EndpointSlotConflict("slot 0 in use"))

    def test_token_config_not_found_404(self):
        self._assert_abort(404, svc.TokenConfigNotFound("x"))

    def test_invalid_request_400(self):
        self._assert_abort(400, svc.InvalidRequest("x"))

    def test_unsupported_vendor_400(self):
        self._assert_abort(400, svc.UnsupportedVendor("x"))

    def test_pin_secret_not_found_400(self):
        self._assert_abort(400, svc.PinSecretNotFound("x"))

    def test_bad_vendor_args_400(self):
        self._assert_abort(400, svc.BadVendorArgs("x"))

    def test_bad_endpoints_400(self):
        self._assert_abort(400, svc.BadEndpoints("x"))

    def test_config_key_unavailable_500(self):
        self._assert_abort(500, svc.ConfigKeyUnavailable("x"))

    def test_target_store_unavailable_500(self):
        self._assert_abort(500, svc.TargetStoreUnavailable("x"))

    def test_endpoint_map_misconfigured_500(self):
        self._assert_abort(500, svc.EndpointMapMisconfigured("x"))

    def test_unknown_reraises(self):
        class Weird(svc.TokenConfigError):
            pass
        self.assertRaises(
            Weird, tokenconfig._abort_service_error, Weird("x"),
        )


class WhenDeleting(utils.BaseTestCase):

    def _unwrap(self, ctrl):
        """Peel decorators off `on_delete` to reach the raw method.

        `enforce_rbac` and `handle_exceptions` use plain closures (no
        `functools.wraps`), so `__wrapped__` is unavailable. Walk the
        closure cells to retrieve the inner function.
        """
        fn = ctrl.on_delete
        while hasattr(fn, "__closure__") and fn.__closure__:
            inner = None
            for cell in fn.__closure__:
                val = cell.cell_contents
                if callable(val) and getattr(val, "__name__", "") in (
                    "handler", "enforcer", "on_delete",
                ):
                    inner = val
                    break
            if inner is None or inner is fn:
                break
            fn = inner
        return fn

    def _patch_env(self, tc=None, delete_side_effect=None):
        project = mock.Mock(id="proj-id", external_id="ext-proj")
        tc_repo = mock.Mock()
        tc_repo.get_by_project_id.return_value = tc

        patches = [
            mock.patch(
                "barbican.api.controllers.tokenconfig.res"
                ".get_or_create_project",
                return_value=project,
            ),
            mock.patch(
                "barbican.api.controllers.tokenconfig.repositories"
                ".get_project_token_config_repository",
                return_value=tc_repo,
            ),
            mock.patch(
                "barbican.api.controllers.tokenconfig.svc.delete_token_config",
                side_effect=delete_side_effect,
            ),
            mock.patch(
                "barbican.api.controllers.tokenconfig.pecan.response",
            ),
            mock.patch(
                "barbican.api.controllers.tokenconfig.pecan.abort",
                side_effect=exc.HTTPError("abort"),
            ),
        ]
        mocks = [p.start() for p in patches]
        self.addCleanup(lambda: [p.stop() for p in patches])
        return project, tc_repo, mocks[2], mocks[3], mocks[4]

    def test_happy_path_sets_204(self):
        tc = _tc()
        _, _, delete_fn, response, _ = self._patch_env(tc=tc)
        ctrl = tokenconfig.TokenConfigController()
        raw = self._unwrap(ctrl)
        result = raw(ctrl, "ext-proj")
        self.assertIsNone(result)
        self.assertEqual(204, response.status)
        delete_fn.assert_called_once()

    def test_missing_aborts_404(self):
        _, _, _, _, abort = self._patch_env(tc=None)
        ctrl = tokenconfig.TokenConfigController()
        raw = self._unwrap(ctrl)
        self.assertRaises(exc.HTTPError, raw, ctrl, "ext-proj")
        self.assertEqual(404, abort.call_args.args[0])

    def test_service_error_maps_to_abort(self):
        tc = _tc()
        _, _, _, _, abort = self._patch_env(
            tc=tc, delete_side_effect=svc.InvalidRequest("boom"),
        )
        ctrl = tokenconfig.TokenConfigController()
        raw = self._unwrap(ctrl)
        self.assertRaises(exc.HTTPError, raw, ctrl, "ext-proj")
        self.assertEqual(400, abort.call_args.args[0])
