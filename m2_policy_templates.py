"""The complete, intentionally small set of local application templates."""
from __future__ import annotations

import re

TEMPLATES = ('all_allow', 'a_only')
ROLE_TEMPLATES = {
    'case-worker': ('业务经办', 'a_only'),
    'cross-app-collaborator': ('跨应用协作', 'all_allow'),
}
_VERSION = re.compile(r'release-[0-9a-f]{32}\Z')


def catalog_for(template, version):
    if type(template) is not str or template not in TEMPLATES:
        raise ValueError('unknown template')
    if type(version) is not str or not _VERSION.fullmatch(version):
        raise ValueError('invalid release version')
    return {'format_version': 1, 'version': version, 'apps': [
        {'app_id': 'app-a', 'display_name': '合成应用A', 'target_id': 'target-a', 'action': 'allow'},
        {'app_id': 'app-b', 'display_name': '合成应用B', 'target_id': 'target-b',
         'action': 'allow' if template == 'all_allow' else 'deny'},
    ]}


def rules_for(template):
    return [{'app_id': app['app_id'], 'target_id': app['target_id'], 'action': app['action']}
            for app in catalog_for(template, 'release-' + '0' * 32)['apps']]


def diff(before, after):
    old, new = rules_for(before), rules_for(after)
    return [{'app_id': a['app_id'], 'target_id': a['target_id'], 'before': a['action'],
             'after': b['action'], 'change': ('unchanged' if a['action'] == b['action'] else
                                              'tighten' if b['action'] == 'deny' else 'relax')}
            for a, b in zip(old, new)]
