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

"""drop project token config project_id unique constraint

Soft-deleting a `ProjectTokenConfig` keeps the row in-place with
`deleted=True`. A plain unique constraint on `project_id` would block
re-onboarding the same project after a soft delete, so drop it here.
The "only one active row per project" invariant is enforced at the
service layer, which filters `deleted=False`.

Revision ID: b19d2cfa4e71
Revises: a7c2e1b4f09d
Create Date: 2026-12-28 00:00:00.000000

"""

# revision identifiers, used by Alembic.
revision = "b19d2cfa4e71"
down_revision = "a7c2e1b4f09d"

from alembic import op


def upgrade():
    with op.batch_alter_table("project_token_configs") as batch_op:
        batch_op.drop_constraint(
            "_project_token_config_project_uc", type_="unique",
        )
