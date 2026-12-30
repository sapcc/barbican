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


from barbican.common import resources
from barbican.common import token_config_service as svc
from barbican.common import utils
from barbican.model import repositories

CONF = repositories.CONF
LOG = utils.getLogger(__name__)

_ENDPOINT_KEYS = {"availability_zone", "port"}
_COMMON_REQUIRED_ARGS = (
    "vendor_type",
    "external_project_id",
    "pin_secret_ref",
    "mkek_label",
    "hmac_label",
)


def _setup_database():
    LOG.debug("Initializing database connection")
    repositories.setup_database_engine_and_factory()
    repositories.start()


def _parse_endpoint(raw):
    """Parse one `availability_zone=AZ,port=P` CLI value."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Invalid --endpoint value: {raw!r}")

    parsed = {}
    for part in raw.split(","):
        if "=" not in part:
            raise ValueError(
                f"Invalid --endpoint segment {part!r}: expected key=value"
            )
        key, _, value = part.partition("=")
        key = key.strip()
        value = value.strip()
        if key not in _ENDPOINT_KEYS:
            raise ValueError(
                f"Unknown --endpoint key {key!r}; expected one of "
                f"{sorted(_ENDPOINT_KEYS)}"
            )
        if key in parsed:
            raise ValueError(f"Duplicate --endpoint key {key!r}")
        if not value:
            raise ValueError(
                f"--endpoint {raw!r} has empty value for {key!r}"
            )
        parsed[key] = value

    missing = _ENDPOINT_KEYS - parsed.keys()
    if missing:
        raise ValueError(
            f"--endpoint {raw!r} missing keys: {sorted(missing)}"
        )

    try:
        port = int(parsed["port"])
    except ValueError:
        raise ValueError(f"--endpoint {raw!r} port must be an integer")
    if not 1 <= port <= 65535:
        raise ValueError(
            f"--endpoint {raw!r} port must be between 1 and 65535"
        )
    return {"availability_zone": parsed["availability_zone"], "port": port}


def _parse_endpoints(args):
    raw_list = getattr(args, "endpoint", None) or []
    if not raw_list:
        raise ValueError(
            "At least one --endpoint availability_zone=AZ,port=P is required"
        )
    return [_parse_endpoint(r) for r in raw_list]


def create_token_config(args):
    if getattr(args, "debug", False):
        LOG.logger.setLevel("DEBUG")

    _setup_database()

    # Step 1: required args.
    LOG.info("[ Step 1 ] Validating arguments...")
    missing = [
        name for name in _COMMON_REQUIRED_ARGS
        if getattr(args, name, None) in (None, "")
    ]
    if missing:
        raise ValueError(f"Missing required arguments: {', '.join(missing)}")

    # Step 2: parse endpoints.
    LOG.info("[ Step 2 ] Parsing endpoints...")
    parsed_endpoints = _parse_endpoints(args)

    # Step 3: resolve project.
    LOG.info("[ Step 3 ] Resolving project %s...", args.external_project_id)
    project = resources.get_or_create_project(args.external_project_id)
    LOG.debug("Barbican project id: %s", project.id)

    # Step 4: delegate the whole onboarding to the service.
    LOG.info("[ Step 4 ] Creating token config...")
    data = {
        "vendor_type": args.vendor_type,
        "endpoints": parsed_endpoints,
        "pin_secret_ref": args.pin_secret_ref,
        "mkek_label": args.mkek_label,
        "hmac_label": args.hmac_label,
        "slot_id": args.slot_id if args.slot_id is not None else 0,
        "token_label": getattr(args, "token_label", None),
        "token_serial_number": getattr(args, "token_serial_number", None),
        "cluster_mode": getattr(args, "cluster_mode", "loadbalance"),
    }
    token_config, target_store = svc.create_token_config(
        project, data, args.external_project_id,
    )

    LOG.info("[ Step 5 ] Done.")
    LOG.info(
        "  Project:        %s  (internal: %s)",
        args.external_project_id, project.id,
    )
    LOG.info("  Token config:   %s", token_config.id)
    LOG.info("  Secret store:   %s  (%s)", target_store.name, target_store.id)

    return token_config
