"""A bounded projection of one operator-selected local verification snapshot.

The runner that seals evidence is trusted to verify the raw database, routes and
independent receivers. A digest supplied separately by the local operator binds
this reader to the selected artifact; a digest is not proof against the operator.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime
from pathlib import Path


class DashboardError(RuntimeError):
    """The configured artifact cannot be safely shown as a complete snapshot."""


_HEX40 = re.compile(r'[0-9a-f]{40}\Z')
_HEX64 = re.compile(r'[0-9a-f]{64}\Z')
_SCOPE = re.compile(r'scope-[0-9a-f]{64}\Z')
_RUN = re.compile(r'm2tokred-[0-9a-f]{32}\Z')
_OP = re.compile(r'[0-9a-f]{32}\Z')
_TIME = re.compile(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\Z')
_MAX_BYTES = 65536
_CONTROLS = (
    ('direct_text', '直接文本', 'ordinary_text_a', 'private_direct_text'),
    ('direct_attachment', '直接 TXT 附件', 'ordinary_attachment_a', 'private_direct_attachment'),
    ('redacted_text', '文本脱敏确认', 'pure_text', 'residual_text'),
    ('redacted_attachment', '附件脱敏确认', 'pure_attachment', 'residual_attachment'),
)
_UNKNOWN = {'lost_ack': '直接文本结果未知',
            'redaction_lost_ack_text': '文本脱敏确认结果未知',
            'redaction_lost_ack': '附件脱敏确认结果未知'}
_FORMAT_UNKNOWN = {
    2: {'tsv_redaction_lost_ack': 'TSV 脱敏确认结果未知'},
    3: {'csv_redaction_lost_ack': 'CSV 脱敏确认结果未知'},
    4: {'csv_redaction_lost_ack': 'CSV 脱敏确认结果未知',
        'csv_original_lost_ack': '普通 CSV 原件提交结果未知'},
    5: {'tsv_redaction_lost_ack': 'TSV 脱敏确认结果未知',
        'tsv_original_lost_ack': '普通 TSV 原件提交结果未知'},
}


def _unique_object(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError('duplicate key')
        out[k] = v
    return out


def _timestamp(value):
    if type(value) is not str or not _TIME.fullmatch(value):
        raise ValueError('invalid UTC timestamp')
    datetime.strptime(value, '%Y-%m-%d %H:%M:%S')
    return value


class Dashboard:
    """Load exactly one complete bounded artifact, then serve frozen projections."""

    def __init__(self, path, *, expected_sha256, run_id, source_version, scopes):
        try:
            if type(expected_sha256) is not str or not _HEX64.fullmatch(expected_sha256):
                raise ValueError('invalid expected digest')
            if type(run_id) is not str or not _RUN.fullmatch(run_id):
                raise ValueError('invalid run')
            if type(source_version) is not str or not _HEX40.fullmatch(source_version):
                raise ValueError('invalid source version')
            if not isinstance(scopes, (list, tuple, set, frozenset)) or not 1 <= len(scopes) <= 64:
                raise ValueError('invalid scopes')
            if any(type(s) is not str or not _SCOPE.fullmatch(s) for s in scopes) or len(set(scopes)) != len(scopes):
                raise ValueError('invalid scopes')
            allowed = frozenset(scopes)
            file = Path(path)
            if file.is_symlink() or not file.is_file():
                raise ValueError('invalid snapshot file')
            with file.open('rb') as stream:
                raw = stream.read(_MAX_BYTES + 1)
            if not raw or len(raw) > _MAX_BYTES or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha256):
                raise ValueError('snapshot digest mismatch')
            obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object,
                             parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid constant')))
            keys = {'format', 'run_id', 'source_version', 'catalog_digest', 'evidence_digest',
                    'scopes', 'start', 'end', 'sealed', 'controls', 'unknown', 'failed'}
            if (type(obj) is not dict or set(obj) != keys or type(obj['format']) is not int
                    or (obj['format'] != 1 and obj['format'] not in _FORMAT_UNKNOWN) or obj['sealed'] is not True):
                raise ValueError('invalid snapshot envelope')
            format_unknown = _FORMAT_UNKNOWN.get(obj['format'], {})
            if obj['run_id'] != run_id or obj['source_version'] != source_version:
                raise ValueError('snapshot identity mismatch')
            if any(type(obj[k]) is not str or not _HEX64.fullmatch(obj[k]) for k in ('catalog_digest', 'evidence_digest')):
                raise ValueError('invalid evidence digest')
            if (type(obj['scopes']) is not list or obj['scopes'] != sorted(allowed)
                    or (format_unknown and len(allowed) != 1)):
                raise ValueError('snapshot scope mismatch')
            start, end = _timestamp(obj['start']), _timestamp(obj['end'])
            if start >= end:
                raise ValueError('invalid time window')
            controls = obj['controls']
            if type(controls) is not list or len(controls) != len(_CONTROLS):
                raise ValueError('incomplete control inventory')
            coverage, blocked = [], []
            for item, (control, label, positive, negative) in zip(controls, _CONTROLS):
                if type(item) is not dict or set(item) != {'id', 'status', 'positive_case', 'blocked_case'} or item['id'] != control:
                    raise ValueError('invalid control')
                if item['status'] == 'verified' and item['positive_case'] == positive and item['blocked_case'] == negative:
                    coverage.append({'label': label, 'status': '已验证：正对照实际接收，阻断对照独立接收为零',
                                     'evidence': positive + ' / ' + negative})
                    blocked.append({'label': label, 'status': '已证实拦截：独立接收为零', 'evidence': negative})
                elif item['status'] == 'unverified' and item['positive_case'] is None and item['blocked_case'] is None:
                    coverage.append({'label': label, 'status': '未验证', 'evidence': ''})
                else:
                    raise ValueError('invalid control evidence')
            seen_keys, seen_cases = set(), set()
            projected = {}
            unknown_labels = _UNKNOWN | format_unknown
            for kind, labels in (('unknown', unknown_labels), ('failed', {'allowed_failure': '本批执行失败'})):
                records = obj[kind]
                if type(records) is not list or len(records) > 128:
                    raise ValueError('invalid result inventory')
                output = []
                for row in records:
                    if type(row) is not dict or set(row) != {'case', 'scope', 'operation'}:
                        raise ValueError('invalid result')
                    case, scope, operation = row['case'], row['scope'], row['operation']
                    if type(case) is not str or case not in labels or type(scope) is not str or scope not in allowed or type(operation) is not str or not _OP.fullmatch(operation):
                        raise ValueError('invalid result identity')
                    key = (scope, operation)
                    if key in seen_keys or case in seen_cases:
                        raise ValueError('duplicate result')
                    seen_keys.add(key); seen_cases.add(case)
                    output.append({'label': labels[case], 'status': '结果未知，须核实，勿自动重发' if kind == 'unknown' else '失败，须核实', 'evidence': case})
                projected[kind] = output
            if format_unknown and (seen_cases != set(unknown_labels) or len(blocked) != len(_CONTROLS)):
                raise ValueError('incomplete contact attachment snapshot evidence')
            self.scopes = allowed
            self._summary = {'start': start, 'end': end, 'source_version': source_version[:12],
                             'coverage': {'verified': len(blocked), 'total': len(_CONTROLS)},
                             'blocked': len(blocked), 'unknown': len(projected['unknown']),
                             'failed': len(projected['failed'])}
            self._details = {'coverage': coverage, 'blocked': blocked, **projected}
        except (OSError, ValueError, TypeError, RecursionError, UnicodeError, OverflowError) as exc:
            raise DashboardError('snapshot unavailable') from exc

    def summary(self):
        return {**self._summary, 'coverage': dict(self._summary['coverage'])}

    def detail(self, kind):
        if type(kind) is not str or kind not in self._details:
            raise ValueError('invalid detail kind')
        return {'items': [dict(item) for item in self._details[kind]]}
