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
Service layer for project token config onboarding and PIN rotation.

Workflow:
  * Decrypt a CU PIN secret via plugin resources
  * Run per-vendor argument with HSM key validation
  * Encrypt the PIN envelope with the TPM HSM config key
  * Insert the ProjectTokenConfig row
  * Flip the project's preferred secret store
  * Create a new PIN secret under the switched store, delete the old one
  * Re-encrypt the PIN envelope (PATCH / rotation)
"""

import uuid

from oslo_utils import timeutils
from sqlalchemy import exc as sa_exc

from oslo_config import cfg

from barbican.common import exception
from barbican.common import hsm_config_key
from barbican.common import secret_store_resolver
from barbican.common import utils
from barbican.model import models
from barbican.model import repositories
from barbican.plugin.crypto import multitenant_p11_crypto
from barbican.plugin.crypto import vendor as vendor_pkg
from barbican.plugin import resources as plugin_res

LOG = utils.getLogger(__name__)

_PIN_CONTENT_TYPE = "text/plain"
_SUPPORTED_VENDORS = frozenset({"utimaco"})


class TokenConfigError(Exception):
    """Base class for all service-layer errors."""


class InvalidRequest(TokenConfigError):
    """Caller-supplied data is invalid (maps to HTTP 400)."""


class HSMValidationFailed(TokenConfigError):
    """Vendor validator rejected args or could not reach the HSM."""


class ConfigKeyUnavailable(TokenConfigError):
    """HSM config key is missing or unreadable."""


class AlreadyExists(TokenConfigError):
    """A ProjectTokenConfig already exists for this project."""


class SlotInUse(TokenConfigError):
    """Another project already uses this vendor_type + slot_id combination."""


class TargetStoreUnavailable(TokenConfigError):
    """No usable SecretStore registered for the vendor."""


class _VendorArgs(object):
    """Attribute that matches what vendor validators expect."""

    def __init__(self, fields, pin, hmac_key_type=None):
        self.vendor_type = fields["vendor_type"]
        self.mkek_label = fields["mkek_label"]
        self.hmac_label = fields["hmac_label"]
        self.slot_id = fields["slot_id"]
        self.token_label = fields.get("token_label")
        self.token_serial_number = fields.get("token_serial_number")
        self.cluster_mode = fields.get("cluster_mode", "loadbalance")
        self.pin = pin
        self.hmac_key_type = hmac_key_type


def resolve_target_store(vendor_type):
    """Return the unique active SecretStore row for `vendor_type`."""
    if vendor_type not in _SUPPORTED_VENDORS:
        raise InvalidRequest(
            f"unsupported vendor_type {vendor_type!r}; "
            f"expected one of {sorted(_SUPPORTED_VENDORS)}"
        )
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


def resolve_pin_by_id(pin_secret_id, project_model):
    """Resolve `pin_secret_id` to `(secret_model, plaintext)`.

    Fetches the secret via the project's current secret store.
    """
    if not pin_secret_id:
        raise InvalidRequest("pin_secret_id is required")

    secret_repo = repositories.get_secret_repository()
    secret = secret_repo.get(
        entity_id=pin_secret_id,
        external_project_id=project_model.external_id,
        suppress_exception=True,
    )
    if secret is None:
        raise InvalidRequest("pin secret not found")

    plaintext = plugin_res.get_secret(
        _PIN_CONTENT_TYPE, secret, project_model,
    )
    if isinstance(plaintext, bytes):
        plaintext = plaintext.decode("utf-8")
    return secret, plaintext


def run_vendor_validation(fields, endpoints, pin,
                          library_path=None, hmac_key_type=None):
    """Dispatch to the vendor validator for `fields["vendor_type"]`.

    Runs both `validate_args` and `validate_keys` (opens an
    authenticated PKCS#11 session and confirms MKEK + HMAC exist).
    """
    vendor_type = fields["vendor_type"]
    if vendor_type not in _SUPPORTED_VENDORS:
        raise InvalidRequest(
            f"unsupported vendor_type {vendor_type!r}; "
            f"expected one of {sorted(_SUPPORTED_VENDORS)}"
        )
    validator = vendor_pkg.VALIDATORS[vendor_type]

    args = _VendorArgs(fields, pin, hmac_key_type=hmac_key_type)
    try:
        validator.validate_args(args)
        validator.validate_keys(
            endpoints, args, library_path=library_path,
        )
    except Exception as exc:
        raise HSMValidationFailed(str(exc)) from exc
    return validator


def encrypt_pin_envelope(plaintext):
    """Encrypt `plaintext` into a PIN envelope.

    Loads the HSM config key and encrypts `plaintext` into the envelope
    stored on `ProjectTokenConfig.credentials`.
    """
    try:
        key = hsm_config_key.load_config_key(cfg.CONF.config_key_path)
        return hsm_config_key.encrypt_pin(plaintext, key)
    except Exception as exc:
        raise ConfigKeyUnavailable(str(exc)) from exc


def build_token_config_row(fields, endpoints, envelope, project_id,
                           validator=None, pin=None):
    """Populate a `ProjectTokenConfig` model without inserting it.

    `pin` is only passed to the vendor's `build_metadata` and never
    stored on the row.
    """
    obj = models.ProjectTokenConfig()
    obj.id = str(uuid.uuid4())
    obj.created_at = timeutils.utcnow()
    obj.updated_at = timeutils.utcnow()
    obj.project_id = project_id
    obj.vendor_type = fields["vendor_type"]
    obj.mkek_label = fields["mkek_label"]
    obj.hmac_label = fields["hmac_label"]
    obj.endpoints = endpoints
    obj.cluster_mode = fields.get("cluster_mode", "loadbalance")
    obj.token_serial_number = fields.get("token_serial_number")
    obj.token_label = fields.get("token_label")
    obj.slot_id = str(fields["slot_id"])
    obj.credentials = envelope
    obj.status = models.States.ACTIVE
    obj.deleted = False

    if validator is not None:
        metadata = validator.build_metadata(
            _VendorArgs(fields, pin=pin), endpoints,
        )
        if metadata:
            obj.vendor_metadata = metadata
    return obj


def rotate_pin_secret(old_secret, plaintext, external_project_id,
                      project_model):
    """Rotate the PIN secret under the project's preferred store.

    Creates a new PIN secret under the project's *current* preferred
    secret store, then deletes `old_secret`. Returns the new secret.
    """
    new_secret = models.Secret({
        "name": old_secret.name,
        "secret_type": old_secret.secret_type,
    })
    new_secret, _ = plugin_res.store_secret(
        unencrypted_raw=plaintext,
        content_type_raw=_PIN_CONTENT_TYPE,
        content_encoding=None,
        secret_model=new_secret,
        project_model=project_model,
    )

    plugin_res.delete_secret(old_secret, external_project_id)

    return new_secret


def assert_no_existing_token_config(project_id):
    """Raise `AlreadyExists` if a token config already exists.

    Looks up by `project_id`.
    """
    tc_repo = repositories.get_project_token_config_repository()
    if tc_repo.get_by_project_id(
            project_id, suppress_exception=True) is not None:
        raise AlreadyExists(
            "a token config already exists for this project"
        )


def assert_slot_not_in_use(vendor_type, slot_id, project_id):
    """Raise `SlotInUse` if another project already holds this vendor + slot.

    No-op when `slot_id` is None (slot not used as the token identifier).
    """
    if slot_id is None:
        return
    tc_repo = repositories.get_project_token_config_repository()
    existing = tc_repo.get_by_vendor_slot(vendor_type, slot_id)
    if existing is not None and existing.project_id != project_id:
        raise SlotInUse(
            f"slot {slot_id!r} is already assigned to another project"
        )


def resolve_plugin_options(target_store):
    """Return `(library_path, hmac_key_type)` for `target_store`.

    Reads from `[multitenant_p11_crypto_plugin:<name>]`.
    """
    plugin_name = getattr(target_store, "crypto_plugin", None)
    if not plugin_name:
        return None, None
    section = f"multitenant_p11_crypto_plugin:{plugin_name}"
    try:
        group = getattr(multitenant_p11_crypto.CONF, section)
    except (cfg.NoSuchOptError, cfg.NoSuchGroupError):
        return None, None
    return (
        getattr(group, "library_path", None),
        getattr(group, "hmac_key_type", None),
    )


def create_token_config(project, fields, endpoints, pin_secret,
                        pin_plaintext, target_store,
                        external_project_id,
                        library_path=None,
                        hmac_key_type=None,
                        skip_hsm_checks=False):
    """End-to-end onboarding transaction."""
    assert_no_existing_token_config(project.id)
    assert_slot_not_in_use(
        fields["vendor_type"], fields.get("slot_id"), project.id,
    )

    resolved_lib, resolved_hmac = resolve_plugin_options(target_store)
    if library_path is None:
        library_path = resolved_lib
    if hmac_key_type is None:
        hmac_key_type = resolved_hmac

    if not skip_hsm_checks:
        validator = run_vendor_validation(
            fields, endpoints, pin_plaintext,
            library_path=library_path, hmac_key_type=hmac_key_type,
        )
    else:
        vendor_type = fields["vendor_type"]
        if vendor_type not in _SUPPORTED_VENDORS:
            raise InvalidRequest(
                f"unsupported vendor_type {vendor_type!r}; "
                f"expected one of {sorted(_SUPPORTED_VENDORS)}"
            )
        validator = vendor_pkg.VALIDATORS[vendor_type]

    envelope = encrypt_pin_envelope(pin_plaintext)

    try:
        row = build_token_config_row(
            fields, endpoints, envelope, project.id,
            validator=validator, pin=pin_plaintext,
        )
        tc_repo = repositories.get_project_token_config_repository()
        tc_repo.create_from(row)

        pss_repo = repositories.get_project_secret_store_repository()
        pss_repo.create_or_update_for_project(project.id, target_store.id)

        new_pin_secret = rotate_pin_secret(
            pin_secret, pin_plaintext, external_project_id, project,
        )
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
    return row, new_pin_secret


def patch_pin_envelope(tc, pin_plaintext):
    """Re-encrypt the PIN envelope on an existing `ProjectTokenConfig`."""
    envelope = encrypt_pin_envelope(pin_plaintext)
    try:
        tc.credentials = envelope
        tc.updated_at = timeutils.utcnow()
        repositories.commit()
    except Exception:
        repositories.rollback()
        raise
    return tc


def patch_token_config_pin(tc, pin_secret, pin_plaintext,
                           external_project_id, project_model):
    """Re-encrypt the PIN envelope and rotate the PIN secret atomically.

    Updates `tc.credentials` with a freshly-encrypted envelope, creates
    a new internal Barbican secret for the PIN under the project's current
    preferred store, and deletes `pin_secret`. Returns `(tc, new_secret)`.
    """
    envelope = encrypt_pin_envelope(pin_plaintext)
    try:
        tc.credentials = envelope
        tc.updated_at = timeutils.utcnow()
        new_pin_secret = rotate_pin_secret(
            pin_secret, pin_plaintext, external_project_id, project_model,
        )
        repositories.commit()
    except Exception:
        repositories.rollback()
        raise
    return tc, new_pin_secret
