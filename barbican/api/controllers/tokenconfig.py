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
HTTP controller for the project token config resource at `/v1/token-config`.
"""

import pecan

from barbican import api
from barbican.api import controllers
from barbican.common import resources as res
from barbican.common import token_config_service as svc
from barbican.common import utils
from barbican.common import validators
from barbican import i18n as u

LOG = utils.getLogger(__name__)


def _serialize(tc, project, store, pin_secret_ref=None):
    # Tenant-facing endpoints: only {availability_zone, port}.
    tenant_endpoints = [
        {"availability_zone": ep.get("availability_zone"),
         "port": ep.get("port")}
        for ep in (tc.endpoints or [])
    ]
    body = {
        "project_id": project.external_id,
        "vendor_type": tc.vendor_type,
        "endpoints": tenant_endpoints,
        "mkek_label": tc.mkek_label,
        "hmac_label": tc.hmac_label,
        "slot_id": tc.slot_id,
        "token_label": tc.token_label,
        "token_serial_number": tc.token_serial_number,
        "secret_store_id": store.id if store is not None else None,
    }
    if pin_secret_ref is not None:
        body["pin_secret_ref"] = pin_secret_ref
    return body


# (exception class) -> (http status, log level, tenant message)
# When tenant message is None, pecan.abort uses str(exc) — safe for exceptions
# whose message only reflects caller-supplied input.
_ERROR_MAP = (
    (svc.AlreadyExists, 409, "warning",
     "A token config already exists for this project"),
    (svc.EndpointSlotConflict, 409, "warning", None),
    (svc.TokenConfigNotFound, 404, "info", "No token config found"),
    (svc.InvalidRequest, 400, "info", None),
    (svc.ConfigKeyUnavailable, 500, "error", "Internal server error"),
    (svc.TargetStoreUnavailable, 500, "error", "Internal server error"),
    (svc.EndpointMapMisconfigured, 500, "error", "Internal server error"),
)


def _abort_service_error(exc):
    """Translate a service-layer error into an HTTP abort."""
    for exc_class, status, level, message in _ERROR_MAP:
        if isinstance(exc, exc_class):
            getattr(LOG, level)(
                "Token config request rejected (%s): %s",
                type(exc).__name__, exc,
            )
            pecan.abort(status, u._(message) if message else str(exc))
            return  # unreachable: pecan.abort raises
    LOG.exception("Unmapped TokenConfigError subclass: %s", type(exc).__name__)
    raise exc


class TokenConfigController(controllers.ACLMixin):
    """Controller for `/v1/token-config`."""

    def __init__(self):
        super().__init__()
        self.post_validator = validators.TokenConfigPostValidator()
        self.patch_validator = validators.TokenConfigPatchValidator()

    @pecan.expose(generic=True)
    def index(self, **kwargs):
        pecan.abort(405)

    @index.when(method="GET", template="json")
    @controllers.handle_exceptions(u._("TokenConfig retrieval"))
    @controllers.enforce_rbac("token_config:get")
    def on_get(self, external_project_id, **kwargs):
        project = res.get_or_create_project(external_project_id)

        try:
            tc, store = svc.get_token_config(project, external_project_id)
        except svc.TokenConfigError as exc:
            _abort_service_error(exc)

        return _serialize(tc, project, store)

    @index.when(method="POST", template="json")
    @controllers.handle_exceptions(u._("TokenConfig creation"))
    @controllers.enforce_rbac("token_config:post")
    @controllers.enforce_content_types(["application/json"])
    def on_post(self, external_project_id, **kwargs):
        data = api.load_body(pecan.request, validator=self.post_validator)
        project = res.get_or_create_project(external_project_id)

        try:
            tc, store = svc.create_token_config(
                project, data, external_project_id,
            )
        except svc.TokenConfigError as exc:
            _abort_service_error(exc)

        pecan.response.status = 201
        pecan.response.headers["Location"] = "/v1/token-config"
        return _serialize(tc, project, store, data["pin_secret_ref"])

    @index.when(method="PATCH", template="json")
    @controllers.handle_exceptions(u._("TokenConfig update"))
    @controllers.enforce_rbac("token_config:patch")
    @controllers.enforce_content_types(["application/json"])
    def on_patch(self, external_project_id, **kwargs):
        data = api.load_body(pecan.request, validator=self.patch_validator)
        project = res.get_or_create_project(external_project_id)

        try:
            tc, store = svc.patch_token_config(
                project, data, external_project_id,
            )
        except svc.TokenConfigError as exc:
            _abort_service_error(exc)

        return _serialize(tc, project, store, data.get("pin_secret_ref"))

    @index.when(method="DELETE", template="json")
    @controllers.handle_exceptions(u._("TokenConfig deletion"))
    @controllers.enforce_rbac("token_config:delete")
    def on_delete(self, external_project_id, **kwargs):
        project = res.get_or_create_project(external_project_id)
        tc_repo = repositories.get_project_token_config_repository()
        tc = tc_repo.get_by_project_id(
            project.id, suppress_exception=True,
        )
        if tc is None:
            pecan.abort(404, u._("No token config found for this project"))

        LOG.debug(
            "Deleting token config %s for project %s (vendor=%s)",
            tc.id, external_project_id, tc.vendor_type,
        )

        try:
            svc.delete_token_config(tc, project)
        except svc.TokenConfigError as exc:
            _abort_service_error(exc)

        pecan.response.status = 204
        LOG.info(
            "Deleted token config %s for project %s (vendor=%s)",
            tc.id, external_project_id, tc.vendor_type,
        )
        return None