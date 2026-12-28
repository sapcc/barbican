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
from barbican.common import hsm_endpoint_map
from barbican.common import resources as res
from barbican.common import token_config_service as svc
from barbican.common import utils
from barbican.common import validators
from barbican import i18n as u
from barbican.model import repositories

LOG = utils.getLogger(__name__)


def _build_endpoints(body):
    try:
        return hsm_endpoint_map.resolve(
            body["vendor_type"], body["endpoints"],
        )
    except hsm_endpoint_map.HSMEndpointMapConfigError as exc:
        LOG.error("HSM endpoint map misconfigured: %s", exc)
        pecan.abort(500, u._("HSM endpoint map is misconfigured"))
    except hsm_endpoint_map.HSMEndpointMapError as exc:
        pecan.abort(400, str(exc))
        return  # unreachable in production; prevents None-return in tests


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
        "slot_id": int(tc.slot_id) if tc.slot_id is not None else None,
        "token_label": tc.token_label,
        "token_serial_number": tc.token_serial_number,
    }
    if store is not None:
        body["secret_store_id"] = store.id
    if pin_secret_ref is not None:
        body["pin_secret_ref"] = pin_secret_ref
    return body


def _abort_service_error(exc):
    """Translate a service-layer error into an HTTP abort."""
    if isinstance(exc, svc.AlreadyExists):
        LOG.warning("Token config creation rejected (already exists): %s", exc)
        pecan.abort(409, u._("A token config already exists for this project"))
    elif isinstance(exc, svc.InvalidRequest):
        pecan.abort(400, str(exc))
    elif isinstance(exc, svc.HSMValidationFailed):
        LOG.warning("HSM validation failed: %s", exc)
        pecan.abort(422, u._("HSM validation failed"))
    elif isinstance(exc, svc.ConfigKeyUnavailable):
        LOG.error("HSM config key unavailable: %s", exc)
        pecan.abort(500, u._("HSM config key is unavailable"))
    elif isinstance(exc, svc.TargetStoreUnavailable):
        LOG.error("No secret store found for vendor: %s", exc)
        pecan.abort(500, u._("No secret store available for this vendor"))
    else:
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
        tc_repo = repositories.get_project_token_config_repository()
        tc = tc_repo.get_by_project_id(
            project.id, suppress_exception=True,
        )
        if tc is None:
            pecan.abort(404, u._("No token config found for this project"))
        store = svc.get_preferred_store(project.id)
        LOG.debug(
            "Retrieved token config %s for project %s",
            tc.id, external_project_id,
        )
        return _serialize(tc, project, store)

    @index.when(method="POST", template="json")
    @controllers.handle_exceptions(u._("TokenConfig creation"))
    @controllers.enforce_rbac("token_config:post")
    @controllers.enforce_content_types(["application/json"])
    def on_post(self, external_project_id, **kwargs):
        data = api.load_body(pecan.request, validator=self.post_validator)
        project = res.get_or_create_project(external_project_id)
        endpoints = _build_endpoints(data)

        LOG.debug(
            "Creating token config for project %s (vendor=%s, slot=%s, "
            "endpoints=%d)",
            external_project_id, data.get("vendor_type"),
            data.get("slot_id"), len(endpoints or []),
        )

        try:
            secret_store = svc.resolve_target_store(data["vendor_type"])
            pin_secret, pin_plaintext = svc.resolve_pin_by_id(
                data["pin_secret_ref"], project,
            )
        except svc.TokenConfigError as exc:
            _abort_service_error(exc)

        try:
            token_config_row, new_pin_secret = svc.create_token_config(
                project=project,
                fields=data,
                endpoints=endpoints,
                pin_secret=pin_secret,
                pin_plaintext=pin_plaintext,
                target_store=secret_store,
                external_project_id=external_project_id,
            )
        except svc.TokenConfigError as exc:
            _abort_service_error(exc)

        pecan.response.status = 201
        pecan.response.headers["Location"] = "/v1/token-config"
        LOG.info(
            "Created token config %s for project %s (vendor=%s, slot=%s)",
            token_config_row.id, external_project_id,
            token_config_row.vendor_type, token_config_row.slot_id,
        )
        return _serialize(
            token_config_row, project, secret_store, new_pin_secret.id,
        )

    @index.when(method="PATCH", template="json")
    @controllers.handle_exceptions(u._("TokenConfig PIN rotation"))
    @controllers.enforce_rbac("token_config:patch")
    @controllers.enforce_content_types(["application/json"])
    def on_patch(self, external_project_id, **kwargs):
        data = api.load_body(pecan.request, validator=self.patch_validator)
        project = res.get_or_create_project(external_project_id)

        tc_repo = repositories.get_project_token_config_repository()
        tc = tc_repo.get_by_project_id(
            project.id, suppress_exception=True,
        )
        if tc is None:
            pecan.abort(404, u._("No token config found for this project"))

        LOG.debug(
            "Rotating PIN for project %s token config %s (vendor=%s)",
            external_project_id, tc.id, tc.vendor_type,
        )

        try:
            pin_secret, pin_plaintext = svc.resolve_pin_by_id(
                data["pin_secret_ref"], project,
            )
            store = svc.get_preferred_store(project.id)
            lib_path, hmac_type = svc.resolve_plugin_options(store)
            svc.run_vendor_validation(
                {
                    "vendor_type": tc.vendor_type,
                    "mkek_label": tc.mkek_label,
                    "hmac_label": tc.hmac_label,
                    "slot_id":
                        int(tc.slot_id) if tc.slot_id is not None else None,
                    "token_label": tc.token_label,
                    "token_serial_number": tc.token_serial_number,
                    "cluster_mode": tc.cluster_mode,
                },
                tc.endpoints, pin_plaintext,
                library_path=lib_path, hmac_key_type=hmac_type,
            )
            tc, new_pin_secret = svc.patch_token_config_pin(
                tc, pin_secret, pin_plaintext,
                external_project_id, project,
            )
        except svc.TokenConfigError as exc:
            _abort_service_error(exc)

        LOG.info(
            "Rotated PIN for project %s token config %s",
            external_project_id, tc.id,
        )
        return _serialize(tc, project, store, new_pin_secret.id)
