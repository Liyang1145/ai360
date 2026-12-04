"""Bounded dashboard projection of a verified U01 batch."""
from contextlib import closing
from datetime import datetime, timedelta
from hashlib import sha256
import hmac
import json
import re
import sqlite3

from m2_dashboard import Dashboard, DashboardError, _timestamp, _unique_object
from m2_demo_audit_snapshot import dashboard_digest
from m2_demo_verify import SUITE_PATH, TABLES, load_cases


_HEX64 = re.compile(r'[0-9a-f]{64}\Z')
_RELEASE = re.compile(r'release-[0-9a-f]{32}\Z')
_CHANNELS = {'text': '正文直接提交', 'attachment': '单个 TXT 直接提交'}
_REPORT_KEYS = {
    'format_version', 'status', 'run_id', 'input_scope', 'template', 'activation',
    'case_count', 'expected_count', 'cases', 'duplicate_attempts', 'database_counts',
    'resource_inventory', 'suite_sha256', 'evidence_scope', 'report_sha256', 'cleanup',
}


def _report(final_raw, run_id):
    report = json.loads(final_raw.decode('ascii'), object_pairs_hook=_unique_object)
    if type(report) is not dict or report.get('status') not in ('passed', 'unknown'):
        raise ValueError('unverified wizard report')
    passed = report['status'] == 'passed'
    keys = _REPORT_KEYS | ({'precleanup_report_sha256'} if passed else set())
    if (report.keys() != keys or type(report['format_version']) is not int
            or report['format_version'] != 1 or report['run_id'] != run_id
            or report['template'] not in ('a_only', 'all_allow')
            or report['suite_sha256'] != sha256(SUITE_PATH.read_bytes()).hexdigest()):
        raise ValueError('invalid wizard report binding')
    scope, active, cleanup = report['input_scope'], report['activation'], report['cleanup']
    if (scope not in ('text_only', 'text_and_txt') or type(active) is not dict
            or set(active) != {'status', 'release_id', 'catalog_version', 'catalog_digest', 'input_scope'}
            or active['status'] != 'activated' or active['release_id'] != active['catalog_version']
            or not _RELEASE.fullmatch(active['release_id']) or not _HEX64.fullmatch(active['catalog_digest'])
            or active['input_scope'] != scope or type(cleanup) is not dict or cleanup.get('run_id') != run_id
            or any(cleanup.get(field) is not True for field in ('services_exit_zero', 'profile_removed', 'scratch_removed'))):
        raise ValueError('wizard activation or cleanup unavailable')
    return report


def _cases(report):
    suite = load_cases()
    ids = suite['scopes'][report['input_scope']]
    by_id = {case['id']: case for case in suite['cases']}
    cases = report['cases']
    if (type(cases) is not list or not 1 <= len(cases) <= len(ids)
            or type(report['case_count']) is not int or report['case_count'] != len(cases)
            or type(report['expected_count']) is not int or report['expected_count'] != len(ids)
            or type(report['duplicate_attempts']) is not int or report['duplicate_attempts'] < 0):
        raise ValueError('invalid wizard case inventory')
    for case, name in zip(cases, ids):
        spec = by_id[name]
        denied = spec['sample'] == 'private' or (spec['app_id'] == 'app-b' and report['template'] == 'a_only')
        states = ('BLOCKED',) if denied else ('SUCCEEDED', 'UNKNOWN')
        if (type(case) is not dict or set(case) != {'id', 'kind', 'app_id', 'state'}
                or case['id'] != name or case['kind'] != spec['kind']
                or case['app_id'] != spec['app_id'] or case['state'] not in states):
            raise ValueError('unexpected wizard case or state')
    states = {case['id']: case['state'] for case in cases}
    blocked_specs = {name: by_id[name] for name, state in states.items() if state == 'BLOCKED'}
    return states, blocked_specs, suite['samples']


def _blocked_requests(con, report, specs, samples, principal, scope, audit_floor):
    if not specs:
        return {}
    decisions = con.execute('''
        SELECT a.audit_id, a.request_id, CASE WHEN length(a.details_json) <= 65536 THEN a.details_json END
        FROM audit_records a
        JOIN security_requests r ON r.request_id = a.request_id
        WHERE a.action = 'DECIDED' AND a.audit_id >= ?
          AND r.decision = 'deny' AND r.state = 'BLOCKED'
        LIMIT ?
    ''', (audit_floor, len(specs) + 1)).fetchall()
    if len(decisions) > len(specs):
        return {}
    candidates = []
    for audit_id, request, raw in decisions:
        try:
            details = json.loads(raw, object_pairs_hook=_unique_object)
        except (ValueError, TypeError, RecursionError):
            continue
        if type(details) is not dict or details.get('decision') != 'deny' or details.get('state') != 'BLOCKED':
            continue
        if con.execute('''
            SELECT NOT (
                EXISTS (SELECT 1 FROM audit_records WHERE request_id = ? AND audit_id <> ?)
                OR EXISTS (SELECT 1 FROM business_operations WHERE leader_request_id = ?)
                OR EXISTS (SELECT 1 FROM operation_attempts WHERE attempt_request_id = ?)
                OR EXISTS (SELECT 1 FROM tool_result_receipts WHERE request_id = ?)
            )
        ''', (request, audit_id, request, request, request)).fetchone()[0]:
            candidates.append((request, details))

    result = {}
    active = report['activation']
    for name, spec in specs.items():
        app, category, kind = spec['app_id'], spec['category'], spec['kind']
        context = {'version': 1, 'scope_id': scope, 'principal_id': principal,
                   'adapter_id': 'm1-managed-browser', 'source_id': report['run_id'],
                   'operation_kind': 'submit_' + kind}
        application = {'app_id': app, 'target_id': 'target-' + app[-1],
                       'version': active['release_id'], 'digest': active['catalog_digest']}
        level = 'unclassified' if category == 'unmatched' else 'strictly_restricted'
        reason = 'POLICY_DENY' if app == 'app-b' else 'RISK_POLICY_DENY'
        route = r'm1g04' if kind == 'text' else r'm2att'
        attachment = None
        if kind == 'attachment':
            data = samples[spec['sample']].encode('utf-8')
            attachment = {'kind': 'text_attachment', 'length': len(data), 'sha256': sha256(data).hexdigest()}
        matches = []
        for request, details in candidates:
            audit_context = details.get('audit_context')
            if (re.fullmatch(route + r':[a-f0-9]{32}:[a-f0-9]{32}', request)
                    and audit_context == context and type(audit_context['version']) is int
                    and details.get('application') == application
                    and details.get('classification') == {'category': category, 'level': level}
                    and details.get('attachment') == attachment
                    and details.get('reason_code') == reason):
                matches.append(request)
        if len(matches) == 1:
            result[name] = matches[0]
    matched = list(result.values())
    return {name: request for name, request in result.items() if matched.count(request) == 1}


def _audit_window(timeline, report, states, blocked_specs, samples, principal, scope):
    duplicates = report['duplicate_attempts']
    succeeded = sum(state == 'SUCCEEDED' for state in states.values())
    unknown = sum(state == 'UNKNOWN' for state in states.values())
    executed = succeeded + unknown
    requests = len(states) + duplicates
    expected = {
        'security_events': 0, 'security_requests': requests, 'business_operations': executed,
        'operation_attempts': executed + duplicates, 'tool_result_receipts': succeeded,
        'audit_records': len(states) + 2 * (executed + duplicates),
    }
    if (report['status'] != ('unknown' if unknown else 'passed')
            or (not unknown and len(states) != report['expected_count'])
            or type(report['database_counts']) is not dict or report['database_counts'] != expected
            or any(type(count) is not int for count in report['database_counts'].values())):
        raise ValueError('inconsistent wizard report counts')
    with closing(timeline._open()) as con:
        con.execute('BEGIN')
        counts = {table: con.execute('SELECT count(*) FROM ' + table).fetchone()[0] for table in TABLES}
        if counts != expected:
            raise ValueError('frozen wizard counts do not match')
        start, last = con.execute('SELECT min(created_at), max(created_at) FROM audit_records').fetchone()
        blocked_requests = {}
        if principal is not None and scope in timeline.scopes:
            blocked_requests = _blocked_requests(con, report, blocked_specs, samples,
                                                 principal, scope, timeline.audit_floor)
    start, last = _timestamp(start), _timestamp(last)
    end = datetime.fromisoformat(last) + timedelta(seconds=1)
    return requests, start, end.isoformat(sep=' ', timespec='seconds'), blocked_requests


class WizardDashboard(Dashboard):
    """Freeze safe metrics for the same batch as the operator's timeline."""

    def __init__(self, final_raw, *, database_sha256, expected_sha256, run_id, timeline, principal=None, scope=None):
        try:
            if (not _HEX64.fullmatch(expected_sha256)
                    or not hmac.compare_digest(dashboard_digest(database_sha256, final_raw), expected_sha256)):
                raise ValueError('wizard dashboard digest mismatch')
            report = _report(final_raw, run_id)
            states, blocked_specs, samples = _cases(report)
            requests, start, end, self._blocked_requests = _audit_window(
                timeline, report, states, blocked_specs, samples, principal, scope)
            channels = ('text',) if report['input_scope'] == 'text_only' else tuple(_CHANNELS)
            coverage, blocked, unknown = [], [], []
            for channel in channels:
                label = _CHANNELS[channel]
                positive, negative, policy = (stem + '_' + channel for stem in ('normal', 'private', 'policy'))
                verified = states.get(positive) == 'SUCCEEDED' and states.get(negative) == 'BLOCKED'
                coverage.append({'label': label,
                                 'status': '已验证：普通样本实收，受限样本零实收' if verified else '未验证',
                                 'evidence': positive + ' / ' + negative if verified else ''})
                for case, purpose in ((negative, '受限样本'), (policy, '应用 B 准入')):
                    if states.get(case) == 'BLOCKED':
                        blocked.append({'label': f'{label} · {purpose}',
                                        'status': '已证实拦截：独立接收为零', 'evidence': case})
                for case, app in ((positive, '应用 A'), (policy, '应用 B')):
                    if states.get(case) == 'UNKNOWN':
                        unknown.append({'label': f'{label} · {app}',
                                        'status': '结果未知，须核实，勿自动重发', 'evidence': case})
            self.scopes = timeline.scopes
            self._summary = {
                'start': start, 'end': end, 'source_version': report['activation']['release_id'],
                'coverage': {'verified': sum(row['evidence'] != '' for row in coverage), 'total': len(channels)},
                'blocked': len(blocked), 'unknown': len(unknown), 'failed': 0, 'requests': requests,
            }
            self._details = {'coverage': coverage, 'blocked': blocked, 'unknown': unknown, 'failed': []}
        except (ValueError, TypeError, OSError, UnicodeError, RecursionError, OverflowError, sqlite3.Error) as exc:
            raise DashboardError('wizard dashboard unavailable') from exc
