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
Service layer for project token config onboarding and updates.

`create_token_config` (POST workflow):
  * Reject (endpoint port, slot_id) tuples already owned by another project
  * Decrypt a CU PIN secret via plugin resources
  * Run per-vendor argument validation (no live HSM probe)
  * Encrypt the PIN envelope with the TPM HSM config key
  * Insert the ProjectTokenConfig row
  * Flip the project's preferred secret store

`patch_token_config` (PATCH workflow):
 * same validation and conflict checks, applied to the merged post-patch view
 * flips the preferred secret store only when `vendor_type` changes
"""

import uuid

from oslo_utils import timeutils
from sqlalchemy import exc as sa_exc

from oslo_config import cfg

from barbican.common import exception
from barbican.common import hsm_config_key
from barbican.common import hsm_endpoint_map
from barbican.common import secret_store_resolver
from barbican.common import utils
from barbican.model import models
from barbican.model import repositories
from barbican.plugin.crypto import vendor as vendor_pkg
from barbican.plugin import resources as plugin_res

LOG = utils.getLogger(__name__)

_SUPPORTED_VENDORS = frozenset({"utimaco"})

_VENDOR_FIELDS = frozenset({
    "vendor_type", "mkek_label", "hmac_label", "slot_id",
    "token_label", "token_serial_number", "cluster_mode",
})


class TokenConfigError(Exception):
    """Base class for all service-layer errors."""


class InvalidRequest(TokenConfigError):
    """Caller-supplied data is invalid (maps to HTTP 400)."""


class UnsupportedVendor(InvalidRequest):
    """`vendor_type` is not supported."""


class PinSecretNotFound(InvalidRequest):
    """`pin_secret_ref` does not resolve to an existing secret."""


class BadVendorArgs(InvalidRequest):
    """The vendor's `validate_args` rejected the request body."""


class BadEndpoints(InvalidRequest):
    """The request's `endpoints` list is invalid."""


class ConfigKeyUnavailable(TokenConfigError):
    """HSM config key is missing or unreadable."""


class AlreadyExists(TokenConfigError):
    """A ProjectTokenConfig already exists for this project."""


class EndpointSlotConflict(TokenConfigError):
    """Another project already owns the same (endpoint port, slot_id).

    A backend partition/container on the HSM (Utimaco: container,
    Thales: partition) is identified by the (port, slot_id) pair.
    Two projects reusing the same pair would share the same backend
    slot, which is never intended.
    """


class TokenConfigNotFound(TokenConfigError):
    """No ProjectTokenConfig exists for this project."""


class TargetStoreUnavailable(TokenConfigError):
    """No usable SecretStore registered for the vendor."""


class EndpointMapMisconfigured(TokenConfigError):
    """The HSM endpoint map config is unreadable or malformed."""


class VendorArgs(object):
    """Attributes passed to vendor `validate_args` / `build_metadata`."""

    def __init__(self, fields):
        self.vendor_type = fields["vendor_type"]
        self.mkek_label = fields["mkek_label"]
        self.hmac_label = fields["hmac_label"]
        self.slot_id = fields.get("slot_id")
        self.token_label = fields.get("token_label")
        self.token_serial_number = fields.get("token_serial_number")
        self.cluster_mode = fields["cluster_mode"]


def _require_supported_vendor(vendor_type):
    if vendor_type not in _SUPPORTED_VENDORS:
        raise UnsupportedVendor(
            f"unsupported vendor_type {vendor_type!r}; "
            f"expected one of {sorted(_SUPPORTED_VENDORS)}"
        )


def _resolve_target_store(vendor_type):
    """Return the unique active SecretStore row for `vendor_type`."""
    _require_supported_vendor(vendor_type)
    try:
        return secret_store_resolver.resolve_secret_store_for_vendor(
            vendor_type,
        )
    except secret_store_resolver.SecretStoreResolutionError as exc:
        raise TargetStoreUnavailable(str(exc)) from exc


def get_preferred_store(project_id):
    """Return the project's currently-preferred SecretStore row.

    Returns `None` when the project has no preference recorded or the
    preferred store row no longer exists.
    """
    pss_repo = repositories.get_project_secret_store_repository()
    pss = pss_repo.get_secret_store_for_project(
        project_id, None, suppress_exception=True,
    )
    if pss is None:
        return None
    stores_repo = repositories.get_secret_stores_repository()
    return stores_repo.get(pss.secret_store_id, suppress_exception=True)


def _resolve_pin_by_id(pin_secret_id, project_model):
    """Resolve `pin_secret_id` to `(secret_model, plaintext)`.

    Fetches the secret via the project's current secret store.
    """
    if not pin_secret_id:
        raise PinSecretNotFound("pin_secret_id is required")

    secret_repo = repositories.get_secret_repository()
    secret = secret_repo.get(
        entity_id=pin_secret_id,
        external_project_id=project_model.external_id,
        suppress_exception=True,
    )
    if secret is None:
        raise PinSecretNotFound("pin secret not found")

    plaintext = plugin_res.get_secret("*/*", secret, project_model)
    if isinstance(plaintext, bytes):
        try:
            plaintext = plaintext.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PinSecretNotFound(
                "pin secret payload is not valid UTF-8"
            ) from exc
    return secret, plaintext


def _run_vendor_validation(args):
    """Dispatch to vendor's `validate_args` for `vendor_args.vendor_type`."""
    vendor_type = args.vendor_type
    _require_supported_vendor(vendor_type)
    validator = vendor_pkg.VALIDATORS[vendor_type]

    try:
        validator.validate_args(args)
    except Exception as exc:
        raise BadVendorArgs(str(exc)) from exc
    return validator


def _encrypt_pin_envelope(plaintext):
    """Encrypt `plaintext` into a PIN envelope.

    Loads the HSM config key and encrypts `plaintext` into the envelope
    stored on `ProjectTokenConfig.credentials`.
    """
    try:
        key = hsm_config_key.load_config_key(cfg.CONF.config_key_path)
        return hsm_config_key.encrypt_pin(plaintext, key)
    except hsm_config_key.HSMConfigKeyError as exc:
        raise ConfigKeyUnavailable(str(exc)) from exc


def _build_token_config_row(fields, endpoints, envelope, project_id,
                            validator, args):
    """Populate a `ProjectTokenConfig` model."""
    obj = models.ProjectTokenConfig()
    obj.id = str(uuid.uuid4())
    obj.created_at = timeutils.utcnow()
    obj.updated_at = timeutils.utcnow()
    obj.project_id = project_id
    obj.vendor_type = fields["vendor_type"]
    obj.mkek_label = fields["mkek_label"]
    obj.hmac_label = fields["hmac_label"]
    obj.endpoints = endpoints
    obj.cluster_mode = fields["cluster_mode"]
    obj.token_serial_number = fields.get("token_serial_number")
    obj.token_label = fields.get("token_label")
    obj.slot_id = fields.get("slot_id")
    obj.credentials = envelope
    obj.status = models.States.ACTIVE
    obj.deleted = False

    metadata = validator.build_metadata(args, endpoints)
    if metadata:
        obj.vendor_metadata = metadata
    return obj


def _assert_no_existing_token_config(project_id):
    """Raise `AlreadyExists` if a token config already exists."""
    tc_repo = repositories.get_project_token_config_repository()
    if tc_repo.get_by_project_id(
            project_id, suppress_exception=True) is not None:
        raise AlreadyExists(
            "a token config already exists for this project"
        )


def _endpoint_ports(endpoints):
    """Return the set of ports used by `endpoints`."""
    return {ep["port"] for ep in endpoints}


def _assert_no_endpoint_slot_conflict(endpoints, slot_id, project_id=None):
    """Raise if another project already uses any (port, slot_id) pair.

    A backend partition/container is identified by `(port, slot_id)`.
    Projects may share a port (same HSM endpoint) as long as the slot
    differs. `project_id`, when supplied, is excluded from the check so
    a project's own existing row never blocks an update.
    """
    incoming_ports = _endpoint_ports(endpoints)

    tc_repo = repositories.get_project_token_config_repository()
    for row in tc_repo.get_active_by_slot(slot_id, for_update=True):
        if project_id is not None and row.project_id == project_id:
            continue
        existing_ports = _endpoint_ports(row.endpoints or [])
        clashes = incoming_ports & existing_ports
        if clashes:
            raise EndpointSlotConflict(
                "endpoint port(s) {ports} with slot_id={slot!r} are "
                "already in use".format(
                    ports=sorted(clashes), slot=slot_id,
                )
            )


def _resolve_endpoints(vendor_type, raw_endpoints):
    try:
        return hsm_endpoint_map.resolve(vendor_type, raw_endpoints)
    except hsm_endpoint_map.HSMEndpointMapConfigError as exc:
        raise EndpointMapMisconfigured(str(exc)) from exc
    except hsm_endpoint_map.HSMEndpointMapError as exc:
        raise BadEndpoints(str(exc)) from exc


def create_token_config(project, data, external_project_id):
    """End-to-end onboarding transaction."""
    _assert_no_existing_token_config(project.id)

    endpoints = _resolve_endpoints(
        data["vendor_type"], data["endpoints"],
    )
    _assert_no_endpoint_slot_conflict(
        endpoints, data.get("slot_id"), project_id=project.id,
    )
    target_store = _resolve_target_store(data["vendor_type"])
    _, pin_plaintext = _resolve_pin_by_id(data["pin_secret_ref"], project)

    LOG.debug(
        "Creating token config for project %s (vendor=%s, slot=%s, "
        "endpoints=%d)",
        external_project_id, data.get("vendor_type"),
        data.get("slot_id"), len(endpoints),
    )

    vendor_args = VendorArgs(data)
    validator = _run_vendor_validation(vendor_args)
    envelope = _encrypt_pin_envelope(pin_plaintext)

    try:
        row = _build_token_config_row(
            data, endpoints, envelope, project.id,
            validator=validator, args=vendor_args,
        )
        tc_repo = repositories.get_project_token_config_repository()
        tc_repo.create_from(row)

        pss_repo = repositories.get_project_secret_store_repository()
        pss_repo.create_or_update_for_project(project.id, target_store.id)

        repositories.commit()
    except (exception.ConstraintCheck, sa_exc.IntegrityError) as exc:
        # Lost the race to another concurrent onboarding for this project.
        repositories.rollback()
        raise AlreadyExists(
            "a token config already exists for this project"
        ) from exc
    except Exception:
        repositories.rollback()
        raise

    LOG.info(
        "Created project token config %s (project=%s, store=%s)",
        row.id, external_project_id, target_store.name,
    )
    return row, target_store


def get_token_config(project, external_project_id):
    """Fetch `project`'s token config and current preferred store."""
    tc_repo = repositories.get_project_token_config_repository()
    tc = tc_repo.get_by_project_id(project.id, suppress_exception=True)
    if tc is None:
        raise TokenConfigNotFound(
            f"no token config exists for project {external_project_id}"
        )
    store = get_preferred_store(project.id)
    if store is None:
        LOG.warning(
            "token config %s for project %s has no preferred secret store",
            tc.id, external_project_id,
        )
    return tc, store


def patch_token_config(project, data, external_project_id):
    """Apply a partial update to `project`'s token config."""
    tc_repo = repositories.get_project_token_config_repository()
    tc = tc_repo.get_by_project_id(project.id, suppress_exception=True)
    if tc is None:
        raise TokenConfigNotFound(
            f"no token config exists for project {external_project_id}"
        )

    LOG.debug(
        "Updating token config for project %s (tc=%s, fields=%s)",
        external_project_id, tc.id, sorted(data.keys()),
    )

    vendor_changed = "vendor_type" in data and (
        data["vendor_type"] != tc.vendor_type
    )

    # Re-resolve endpoints when either the list or the vendor changed —
    # the endpoint map is keyed by vendor.
    new_endpoints = None
    if "endpoints" in data or vendor_changed:
        new_endpoints = _resolve_endpoints(
            data.get("vendor_type", tc.vendor_type),
            data.get("endpoints", tc.endpoints),
        )

    # Build a post-patch view of the vendor-shaped args for validation and
    # conflict checks, without mutating `tc` yet.
    post_args = _vendor_args_from_row(tc, overrides=data)
    effective_endpoints = (
        new_endpoints if new_endpoints is not None else tc.endpoints
    )

    if _VENDOR_FIELDS & data.keys():
        validator = _run_vendor_validation(post_args)
    else:
        validator = vendor_pkg.VALIDATORS[tc.vendor_type]

    if "endpoints" in data or "slot_id" in data or vendor_changed:
        _assert_no_endpoint_slot_conflict(
            effective_endpoints, post_args.slot_id, project_id=project.id,
        )

    # PIN rotation when caller sent a new secret ref.
    new_envelope = None
    if "pin_secret_ref" in data:
        _, pin_plaintext = _resolve_pin_by_id(
            data["pin_secret_ref"], project,
        )
        new_envelope = _encrypt_pin_envelope(pin_plaintext)

    # Resolve the target secret store.
    if vendor_changed:
        target_store = _resolve_target_store(data["vendor_type"])
    else:
        target_store = get_preferred_store(project.id)
        if target_store is None:
            LOG.error(
                "token config %s for project %s has no preferred secret store",
                tc.id, external_project_id,
            )
            raise TargetStoreUnavailable(
                "no preferred secret store for this project"
            )

    try:
        _apply_fields_to_row(tc, data, new_endpoints, new_envelope)

        if _VENDOR_FIELDS & data.keys() or new_endpoints is not None:
            metadata = validator.build_metadata(post_args, tc.endpoints)
            if metadata:
                tc.vendor_metadata = metadata

        if vendor_changed:
            pss_repo = repositories.get_project_secret_store_repository()
            pss_repo.create_or_update_for_project(
                project.id, target_store.id,
            )

        repositories.commit()
    except Exception:
        repositories.rollback()
        raise

    LOG.info(
        "Updated project token config %s (project=%s)",
        tc.id, external_project_id,
    )
    return tc, target_store


def _vendor_args_from_row(tc, overrides=None):
    """Build a `VendorArgs` from `tc`, optionally overlaid with `overrides`."""
    fields = {
        "vendor_type": tc.vendor_type,
        "mkek_label": tc.mkek_label,
        "hmac_label": tc.hmac_label,
        "slot_id": tc.slot_id,
        "token_label": tc.token_label,
        "token_serial_number": tc.token_serial_number,
        "cluster_mode": tc.cluster_mode,
    }
    if overrides:
        fields.update({k: v for k, v in overrides.items() if k in fields})
    return VendorArgs(fields)


def _apply_fields_to_row(tc, data, new_endpoints, new_envelope):
    """Mutate `tc` in place with the patched fields."""
    if "vendor_type" in data:
        tc.vendor_type = data["vendor_type"]
    if "mkek_label" in data:
        tc.mkek_label = data["mkek_label"]
    if "hmac_label" in data:
        tc.hmac_label = data["hmac_label"]
    if "slot_id" in data:
        tc.slot_id = data["slot_id"]
    if "token_label" in data:
        tc.token_label = data["token_label"]
    if "token_serial_number" in data:
        tc.token_serial_number = data["token_serial_number"]
    if "cluster_mode" in data:
        tc.cluster_mode = data["cluster_mode"]
    if new_endpoints is not None:
        tc.endpoints = new_endpoints
    if new_envelope is not None:
        tc.credentials = new_envelope

    tc.updated_at = timeutils.utcnow()


def delete_token_config(project, external_project_id):
    """Soft-delete `project`'s token config and clear its preferred store."""
    tc_repo = repositories.get_project_token_config_repository()
    tc = tc_repo.get_by_project_id(project.id, suppress_exception=True)
    if tc is None:
        raise TokenConfigNotFound(
            f"no token config exists for project {external_project_id}"
        )

    LOG.debug(
        "Deleting token config for project %s (tc=%s, vendor=%s)",
        external_project_id, tc.id, tc.vendor_type,
    )

    pss_repo = repositories.get_project_secret_store_repository()
    try:
        tc.credentials = {}
        tc.delete()
        pss = pss_repo.get_secret_store_for_project(
            project.id, None, suppress_exception=True,
        )
        if pss is not None:
            pss_repo.delete_entity_by_id(pss.id, project.external_id)
        repositories.commit()
    except Exception:
        repositories.rollback()
        raise

    LOG.info(
        "Deleted token config %s for project %s (vendor=%s)",
        tc.id, external_project_id, tc.vendor_type,
    )
