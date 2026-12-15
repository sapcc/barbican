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

"""drop hsm_partition_configs

Supersedes the per-project HSM partition table (introduced in
3afe6ad4bc3d) that is now replaced by project_token_configs.

Revision ID: a7c2e1b4f09d
Revises: f03174aade89
Create Date: 2026-12-03 00:00:00.000000

"""

# revision identifiers, used by Alembic.
revision = "a7c2e1b4f09d"
down_revision = "f03174aade89"

from alembic import op


def upgrade():
    op.drop_index(
        op.f("ix_hsm_partition_configs_project_id"),
        table_name="hsm_partition_configs",
    )
    op.drop_table("hsm_partition_configs")
