"""Open a sealed local demo in the read-only audit console."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory

from m2_audit_console import serve_local
from m2_audit_timeline import Timeline
from m2_dashboard import DashboardError
from m2_demo_audit_snapshot import (DATABASE_NAME, FINAL_REPORT_NAME, MAX_SNAPSHOT_BYTES,
                                    read_final_report, read_snapshot)
from m2_demo_host import DemoError, EMPLOYEE, _safe_path
from m2_table_dashboard import TableDashboard
from m2_wizard_dashboard import WizardDashboard
from operation_identity import stable_scope


def _local_directory(directory):
    path = Path(directory)
    if '..' in path.parts or (path.anchor and not path.is_absolute()):
        raise ValueError('use an ordinary local evidence directory')
    path = path.absolute()
    if os.name == 'nt':
        import ctypes

        if (not re.fullmatch(r'[A-Za-z]:', path.drive)
                or any(os.path.isreserved(part) for part in path.parts[1:])
                or ctypes.windll.kernel32.GetDriveTypeW(path.anchor) not in (2, 3, 5, 6)):
            raise ValueError('use an ordinary local evidence directory')
    path = _safe_path(path)
    if not path.is_dir():
        raise ValueError('evidence directory is unavailable')
    return path


def _local_scope(run_id):
    principal = 'windows-lab:' + sha256(EMPLOYEE.sid.encode('ascii')).hexdigest()
    return principal, stable_scope('m1-managed-browser', principal, run_id)


@contextmanager
def open_snapshot(directory, run_id, expected_sha256):
    if type(run_id) is not str or not re.fullmatch(r'(?:csvdemo|u01)-[0-9a-f]{32}', run_id):
        raise ValueError('use the run ID from the sealed demo')
    if type(expected_sha256) is not str or not re.fullmatch(r'[0-9a-fA-F]{64}', expected_sha256):
        raise ValueError('use the SHA-256 printed at sealing or recorded in the accepted manifest')
    evidence = _local_directory(directory)
    if evidence.name != f'{run_id}.evidence':
        raise ValueError('evidence directory name does not match the run ID')
    try:
        raw = read_snapshot(evidence / DATABASE_NAME)
    except OSError as exc:
        raise ValueError('sealed SQLite database is unavailable') from exc
    if sha256(raw).hexdigest() != expected_sha256.lower():
        raise ValueError('sealed database SHA-256 does not match the expected value')

    principal, scope = _local_scope(run_id)
    aliases = {'principal': {principal: '合成员工'}, 'source': {run_id: '本次受控浏览器'},
               'action': {'submit_attachment': '发送附件', 'submit_text': '发送文本'}}
    with TemporaryDirectory(prefix='ai360-tsv-audit-') as temporary:
        snapshot = Path(temporary) / DATABASE_NAME
        snapshot.write_bytes(raw)
        yield Timeline(snapshot, [scope], aliases, audit_floor=1)


def open_dashboard(directory, run_id, expected_database_sha256, expected_dashboard_sha256, timeline):
    if type(run_id) is not str or not re.fullmatch(r'(?:csvdemo|u01)-[0-9a-f]{32}', run_id):
        raise DashboardError('use the run ID from the sealed demo')
    if any(type(digest) is not str or not re.fullmatch(r'[0-9a-fA-F]{64}', digest)
           for digest in (expected_database_sha256, expected_dashboard_sha256)):
        raise DashboardError('use the digests printed by the sealed demo')
    database_sha256 = expected_database_sha256.lower()
    try:
        evidence = _local_directory(directory)
        principal, scope = _local_scope(run_id)
        if (evidence.name != f'{run_id}.evidence' or timeline.scopes != {scope}
                or sha256(read_snapshot(timeline.path)).hexdigest() != database_sha256):
            raise ValueError('dashboard evidence does not match the audit snapshot')
        raw = read_final_report(evidence / FINAL_REPORT_NAME)
    except (DemoError, ValueError, OSError) as exc:
        raise DashboardError('dashboard evidence unavailable') from exc
    if run_id.startswith('csvdemo-'):
        dashboard = TableDashboard(raw, database_sha256=database_sha256,
                                   expected_sha256=expected_dashboard_sha256.lower(), run_id=run_id,
                                   timeline=timeline, principal=principal, scope=scope)
    else:
        dashboard = WizardDashboard(raw, database_sha256=database_sha256,
                                    expected_sha256=expected_dashboard_sha256.lower(),
                                    run_id=run_id, timeline=timeline, principal=principal, scope=scope)
    dashboard._verified_timeline = timeline
    return dashboard


def main():
    parser = argparse.ArgumentParser(description='AI 360 read-only audit viewer for sealed text, TXT, CSV and TSV demos')
    parser.add_argument('--evidence', required=True, help='sealed demo evidence directory')
    parser.add_argument('--run-id', required=True, help='run ID from the sealed demo')
    parser.add_argument('--sha256', required=True, help='trusted digest of the sealed database')
    parser.add_argument('--dashboard-sha256', help='trusted combined digest of the sealed dashboard')
    args = parser.parse_args()
    try:
        with open_snapshot(args.evidence, args.run_id, args.sha256) as timeline:
            options = {'wait_for_requests': True}
            if args.dashboard_sha256 is not None:
                try:
                    dashboard = open_dashboard(args.evidence, args.run_id, args.sha256, args.dashboard_sha256, timeline)
                except DashboardError:
                    label = '表格' if args.run_id.startswith('csvdemo-') else '向导'
                    print(f'{label}首页证据不可用，继续只读审计。', file=sys.stderr)
                else:
                    options.update(dashboard=dashboard, dashboard_enabled=True)
            serve_local(timeline, **options)
    except (DemoError, ValueError, OSError, EOFError) as exc:
        print(f'Cannot start the sealed demo audit viewer: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
