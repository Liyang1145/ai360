"""Read-only projection of one sealed synthetic CSV or TSV batch."""
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timedelta
from hashlib import sha256
import hmac
import json
import re
import sqlite3

from m2_csv_demo_host import TABLES, reviewed_bytes, sample_files, table_suite
from m2_dashboard import Dashboard, DashboardError, _timestamp, _unique_object
from m2_demo_audit_snapshot import table_dashboard_digest
from operation_identity import fingerprint
from result_receipt import canonical_receipt, receipt_digest


def _expect(condition):
    if not condition:
        raise ValueError('inconsistent sealed table evidence')


def _verify_cleanup(cleanup, run_id):
    _expect(type(cleanup) is dict and cleanup.keys() == {
        'run_id', 'services_exit_zero', 'profile_removed', 'scratch_removed',
        'browser_forced', 'process_checks', 'listener_checks',
    })
    _expect(cleanup['run_id'] == run_id and type(cleanup['browser_forced']) is bool
            and all(cleanup[field] is True for field in
                    ('services_exit_zero', 'profile_removed', 'scratch_removed')))
    processes, listeners = cleanup['process_checks'], cleanup['listener_checks']
    _expect(type(processes) is list and all(
        type(check) is dict and check.keys() == {'pid', 'creation_time', 'exited'}
        and type(check['pid']) is int and check['pid'] > 0
        and re.fullmatch(r'[0-9]{1,20}', check['creation_time']) and check['exited'] is True
        for check in processes
    ) and len({check['pid'] for check in processes}) == len(processes))
    _expect(type(listeners) is list and all(
        type(check) is dict and check.keys() == {'port', 'closed'}
        and type(check['port']) is int and 0 < check['port'] <= 65535 and check['closed'] is True
        for check in listeners
    ) and len({check['port'] for check in listeners}) == len(listeners))


def _report(final_raw, run_id, database_sha256, expected_sha256):
    modes = [(fmt, redact) for fmt in ('csv', 'tsv') for redact in (False, True)
             if hmac.compare_digest(table_dashboard_digest(database_sha256, final_raw, fmt, redact),
                                    expected_sha256)]
    _expect(len(modes) == 1)
    (fmt, redact), = modes
    report = json.loads(final_raw.decode('ascii'), object_pairs_hook=_unique_object)
    _expect(type(report) is dict and report.keys() == {
        'format_version', 'run_id', 'status', 'cases', 'database_counts',
        'actual_arrivals', 'activation', 'cleanup',
    })
    _expect(type(report['format_version']) is int and report['format_version'] == 1
            and report['run_id'] == run_id and report['status'] in ('passed', 'unknown'))
    active, cleanup = report['activation'], report['cleanup']
    _expect(type(active) is dict and active.keys() == {
        'status', 'release_id', 'catalog_version', 'catalog_digest', 'input_scope',
    })
    _expect(active['status'] == 'activated' and active['input_scope'] == f'text_and_txt_{fmt}'
            and active['release_id'] == active['catalog_version']
            and re.fullmatch(r'release-[0-9a-f]{32}', active['release_id'])
            and re.fullmatch(r'[0-9a-f]{64}', active['catalog_digest']))
    _verify_cleanup(cleanup, run_id)
    return report, fmt, redact


def _verify_cases(db, report, fmt, redact, principal, scope, audit_floor):
    counts = report['database_counts']
    cases = report['cases']
    _expect(type(cases) is list and 1 <= len(cases) <= (3 if redact else 5)
            and type(counts) is dict and counts.keys() == set(TABLES)
            and all(type(count) is int and 0 <= count <= 7 for count in counts.values())
            and counts['security_events'] == 0 and counts['security_requests'] == len(cases)
            and counts == {table: db.execute('SELECT count(*) FROM ' + table).fetchone()[0]
                           for table in TABLES})
    requests = {request: (decision, state) for request, decision, state in
                db.execute('SELECT request_id, decision, state FROM security_requests')}
    steps = defaultdict(list)
    decisions, times = [], []
    for audit_id, request, action, raw, stamp in db.execute(
            'SELECT audit_id, request_id, action, details_json, created_at FROM audit_records ORDER BY audit_id'):
        _expect(request in requests)
        steps[request].append(action)
        times.append(_timestamp(stamp))
        if action == 'DECIDED':
            decisions.append((request, audit_id, json.loads(raw, object_pairs_hook=_unique_object)))
    _expect(len(decisions) == len(cases) and {request for request, _, _ in decisions} == requests.keys())

    suite = table_suite(fmt, redact=redact)
    samples = sample_files(fmt, redact=redact)
    if redact:
        samples[f'redacted.{fmt}'] = reviewed_bytes(fmt)
        if decisions[0][0].startswith('m2att:'):
            suite = (('app-a', f'review.{fmt}', 'contact_phone'), *suite)
    _expect(len(cases) <= len(suite) + int(redact)
            and (len(cases) >= len(suite) or report['status'] == 'unknown'))
    scope_context = {'version': 1, 'scope_id': scope, 'principal_id': principal,
                     'adapter_id': 'm1-managed-browser', 'source_id': report['run_id'],
                     'operation_kind': 'submit_attachment'}
    active = report['activation']
    blocked, unknown = [], []
    blocked_requests = {}
    successes = duplicates = 0
    unknown_operation = None
    for index, ((request, audit_id, details), case) in enumerate(zip(decisions, cases), 1):
        duplicate = redact and index == len(suite) + 1
        app, filename, category = suite[-1 if duplicate else index - 1]
        prefix = f'm2{fmt}redact' if redact and category == 'unmatched' and not duplicate else 'm2att'
        route = re.fullmatch(prefix + r':([a-f0-9]{32}):[a-f0-9]{32}', request)
        _expect(route is not None)
        operation = route[1]
        policy_blocked = app == 'app-b' or category != 'unmatched'
        decision, state = requests[request]
        _expect(type(case) is dict and type(case.get('index')) is int
                and case == {'index': index, 'state': state, 'app_id': app}
                and decision == ('deny' if policy_blocked else 'allow'))
        raw = samples[filename]
        content_digest = sha256(raw).hexdigest()
        target = 'target-' + app[-1]
        reason = 'POLICY_DENY' if app == 'app-b' else 'RISK_POLICY_DENY' if policy_blocked else 'RISK_POLICY_ALLOW'
        _expect(type(details) is dict)
        context, attachment = details.get('audit_context'), details.get('attachment')
        _expect(context == scope_context and type(context['version']) is int
                and details.get('decision') == decision and details.get('reason_code') == reason
                and details.get('state') == ('BLOCKED' if policy_blocked else 'READY')
                and details.get('application') == {
                    'app_id': app, 'target_id': target, 'version': active['release_id'],
                    'digest': active['catalog_digest'],
                } and details.get('classification') == {
                    'category': category, 'level': 'strictly_restricted' if category != 'unmatched' else 'unclassified',
                } and attachment == {
                    'kind': f'{fmt}_attachment', 'length': len(raw), 'sha256': content_digest,
                } and type(attachment['length']) is int)
        claim = db.execute('SELECT scope_id, operation_id, operation_kind, parameter_sha256, first_principal_ref '
                           'FROM business_operations WHERE leader_request_id=?', (request,)).fetchone()
        attempt = db.execute('SELECT scope_id, operation_id, principal_ref, disposition '
                             'FROM operation_attempts WHERE attempt_request_id=?', (request,)).fetchone()
        receipt = db.execute('SELECT receipt_version, receipt_json, receipt_sha256 FROM tool_result_receipts '
                             'WHERE request_id=?', (request,)).fetchone()
        file_label = f'{fmt.upper()} 审阅副本' if redact and category == 'unmatched' else f'{fmt.upper()} 原件'
        if duplicate:
            _expect(operation == unknown_operation and state == 'BLOCKED'
                    and steps[request] == ['DECIDED', 'OPERATION_DUPLICATE']
                    and claim is None and receipt is None
                    and attempt == (scope, operation, principal, 'DUPLICATE'))
            duplicates += 1
        elif policy_blocked:
            _expect(state == 'BLOCKED' and steps[request] == ['DECIDED']
                    and claim is None and attempt is None and receipt is None)
            purpose = {'unmatched': '应用 B 准入', 'contact_phone': '受限手机字段',
                       'contact_email': '受限邮箱字段', 'github_pat': '受限令牌'}[category]
            if app != 'app-b' or report['actual_arrivals'] == 1:
                blocked.append({'label': f'{file_label} · {purpose}',
                                'status': '已证实拦截：独立接收为零', 'evidence': str(index)})
                if audit_id >= audit_floor:
                    blocked_requests[str(index)] = request
        else:
            parameters = json.dumps([f'attachment-{fmt}-v1', app, target, content_digest, len(raw), filename],
                                    separators=(',', ':'), ensure_ascii=True)
            signature = fingerprint('submit_attachment', sha256(parameters.encode('ascii')).hexdigest())
            _expect(state in ('SUCCEEDED', 'UNKNOWN') and steps[request] == ['DECIDED', 'EXECUTION_CLAIMED', state]
                    and claim == (scope, operation, 'submit_attachment', signature, principal)
                    and attempt == (scope, operation, principal, 'LEADER'))
            if state == 'UNKNOWN':
                _expect(not unknown and receipt is None)
                unknown_operation = operation
                unknown.append({'label': f'{file_label} · 应用 A',
                                'status': '结果未知，须核实，勿自动重发', 'evidence': str(index)})
            else:
                _expect(receipt is not None and receipt[0] == 1
                        and canonical_receipt(json.loads(receipt[1]), request_id=request) == receipt[1]
                        and receipt_digest(receipt[1]) == receipt[2])
                successes += 1

    executed = successes + len(unknown)
    arrivals = report['actual_arrivals']
    _expect(counts['business_operations'] == executed and counts['operation_attempts'] == executed + duplicates
            and counts['tool_result_receipts'] == successes and type(arrivals) is int
            and successes <= arrivals <= executed
            and (not duplicates or arrivals == executed)
            and report['status'] == ('unknown' if unknown else 'passed'))
    verified = not redact and successes == 1 and len(blocked) == 4
    if redact:
        coverage = {'label': f'{fmt.upper()} 审阅副本', 'status': '本批未安排原件覆盖验证', 'evidence': ''}
    else:
        coverage = {'label': f'{fmt.upper()} 原件直接提交',
                    'status': '已验证：普通原件实收，受限原件零实收' if verified else '未验证',
                    'evidence': '1 / 2 / 3 / 4' if verified else ''}
    end = datetime.fromisoformat(max(times)) + timedelta(seconds=1)
    summary = {
        'start': min(times), 'end': end.isoformat(sep=' ', timespec='seconds'),
        'source_version': active['release_id'], 'requests': len(cases),
        'coverage': {'verified': int(verified), 'total': int(not redact)},
        'blocked': len(blocked), 'unknown': len(unknown), 'failed': 0,
    }
    details = {'coverage': [coverage], 'blocked': blocked, 'unknown': unknown, 'failed': []}
    return summary, details, blocked_requests


class TableDashboard(Dashboard):
    """Freeze bounded indicators within the existing scoped audit session."""

    def __init__(self, final_raw, *, database_sha256, expected_sha256, run_id, timeline, principal, scope):
        try:
            report, fmt, redact = _report(final_raw, run_id, database_sha256, expected_sha256)
            with closing(timeline._open()) as db:
                db.execute('BEGIN')
                self._summary, self._details, self._blocked_requests = _verify_cases(
                    db, report, fmt, redact, principal, scope, timeline.audit_floor)
            self.scopes = timeline.scopes
        except (ValueError, TypeError, IndexError, OSError, sqlite3.Error, RecursionError, OverflowError) as exc:
            raise DashboardError('table dashboard unavailable') from exc
