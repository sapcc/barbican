#  Licensed under the Apache License, Version 2.0 (the "License"); you may
#  not use this file except in compliance with the License. You may obtain
#  a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#  WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#  License for the specific language governing permissions and limitations
#  under the License.

from oslo_log import versionutils
from oslo_policy import policy

from barbican.common.policies import base


deprecated_get = policy.DeprecatedRule(
    name='token_config:get',
    check_str='rule:admin',
    deprecated_reason=base.LEGACY_POLICY_DEPRECATION,
    deprecated_since=versionutils.deprecated.WALLABY,
)
deprecated_post = policy.DeprecatedRule(
    name='token_config:post',
    check_str='rule:admin',
    deprecated_reason=base.LEGACY_POLICY_DEPRECATION,
    deprecated_since=versionutils.deprecated.WALLABY,
)
deprecated_patch = policy.DeprecatedRule(
    name='token_config:patch',
    check_str='rule:admin',
    deprecated_reason=base.LEGACY_POLICY_DEPRECATION,
    deprecated_since=versionutils.deprecated.WALLABY,
)
deprecated_delete = policy.DeprecatedRule(
    name='token_config:delete',
    check_str='rule:admin',
    deprecated_reason=base.LEGACY_POLICY_DEPRECATION,
    deprecated_since=versionutils.deprecated.WALLABY,
)


rules = [
    policy.DocumentedRuleDefault(
        name='token_config:get',
        check_str='True:%(enforce_new_defaults)s and role:admin',
        scope_types=['project'],
        description='Read the project token config.',
        operations=[
            {'path': '/v1/token-config', 'method': 'GET'},
        ],
        deprecated_rule=deprecated_get,
    ),
    policy.DocumentedRuleDefault(
        name='token_config:post',
        check_str='True:%(enforce_new_defaults)s and role:admin',
        scope_types=['project'],
        description='Create the project token config.',
        operations=[
            {'path': '/v1/token-config', 'method': 'POST'},
        ],
        deprecated_rule=deprecated_post,
    ),
    policy.DocumentedRuleDefault(
        name='token_config:patch',
        check_str='True:%(enforce_new_defaults)s and role:admin',
        scope_types=['project'],
        description='Rotate the CU PIN on the project token config.',
        operations=[
            {'path': '/v1/token-config', 'method': 'PATCH'},
        ],
        deprecated_rule=deprecated_patch,
    ),
    policy.DocumentedRuleDefault(
        name='token_config:delete',
        check_str='True:%(enforce_new_defaults)s and role:admin',
        scope_types=['project'],
        description='Soft-delete the project token config.',
        operations=[
            {'path': '/v1/token-config', 'method': 'DELETE'},
        ],
        deprecated_rule=deprecated_delete,
    ),
]


def list_rules():
    return rules
