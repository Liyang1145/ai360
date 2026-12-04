"""Read-only, bounded projection of trusted local decision audit steps.

This is not a principal authentication service; callers must authorize the
session independently and supply only the configured scope set.
"""
from __future__ import annotations
import base64
import hashlib
import hmac
import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from urllib.parse import quote

from operation_identity import stable_scope
from result_receipt import canonical_receipt, receipt_digest
from sqlite_store import _validate_existing_v3, SecurityStoreError

COVERAGE = '仅显示具有可信上下文且属于获准范围的决策步骤；历史缺失上下文、预览取消及无归属诊断不在此视图。'
_FILTERS = frozenset(('start', 'end', 'principal', 'source', 'action', 'decision', 'outcome'))
_ACTIONS = {'DECIDED': '决策', 'EXECUTION_CLAIMED': '执行申领', 'SUCCEEDED': '执行成功',
            'FAILED': '执行失败', 'UNKNOWN': '结果未知', 'RECOVERED_UNKNOWN': '恢复后结果未知', 'OPERATION_DUPLICATE': '重复请求',
            'OPERATION_CONFLICT': '操作冲突'}
_DECISIONS = frozenset(('allow', 'deny', 'review', 'restrict'))
_STATES = frozenset(('BLOCKED', 'READY', 'EXECUTING', 'SUCCEEDED', 'FAILED', 'UNKNOWN'))
_TIME = re.compile(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\Z')
_SAFE_LABEL = re.compile(r'[\w .\-\u4e00-\u9fff]{1,64}\Z')

class TimelineError(RuntimeError):
    pass

class Timeline:
    def __init__(self, path, scopes, aliases, *, audit_floor):
        if type(audit_floor) is not int or audit_floor < 1:
            raise ValueError('trusted audit floor required')
        self.audit_floor = audit_floor
        self.path = Path(path).resolve(strict=True)
        if not self.path.is_file() or not isinstance(scopes, (list, tuple, set, frozenset)) or not 1 <= len(scopes) <= 64:
            raise ValueError('invalid fixed database or scope list')
        self.scopes = frozenset(scopes)
        if any(not isinstance(s, str) or not re.fullmatch(r'scope-[0-9a-f]{64}', s) for s in self.scopes):
            raise ValueError('invalid scope')
        if type(aliases) is not dict or set(aliases) != {'principal', 'source', 'action'}:
            raise ValueError('three alias maps required')
        self.aliases = {}
        for group, values in aliases.items():
            if type(values) is not dict or len(values) > 256:
                raise ValueError('invalid aliases')
            if any(type(k) is not str or not 1 <= len(k) <= 128 or type(v) is not str or not _SAFE_LABEL.fullmatch(v)
                   for k, v in values.items()):
                raise ValueError('invalid aliases')
            self.aliases[group] = dict(values)
        self._key = __import__('secrets').token_bytes(32)
        self._slots = threading.BoundedSemaphore(4)
        self._cursor_lock = threading.Lock()
        self._cursors = {}
        self._references = {}

    def _open(self):
        # URI built from resolved fixed path; no creation, migration or repair.
        con = sqlite3.connect(self.path.as_uri() + '?mode=ro', uri=True, timeout=0.2, isolation_level=None)
        con.execute('PRAGMA query_only=ON')
        con.execute('PRAGMA busy_timeout=200')
        return con

    def _context(self, raw):
        try:
            details = json.loads(raw)
            if type(details) is not dict: raise ValueError('invalid audit')
            c = details.get('audit_context')
        except (ValueError, TypeError, RecursionError):
            raise TimelineError('audit data unavailable')
        if c is None:  # legacy requests lack authoritative attribution
            return None
        keys = {'version', 'scope_id', 'principal_id', 'adapter_id', 'source_id', 'operation_kind'}
        if type(c) is not dict or set(c) != keys or type(c['version']) is not int or c['version'] != 1:
            raise TimelineError('audit data unavailable')
        if any(type(c[k]) is not str or not 1 <= len(c[k]) <= 128 for k in keys - {'version'}):
            raise TimelineError('audit data unavailable')
        if stable_scope(c['adapter_id'], c['principal_id'], c['source_id']) != c['scope_id']:
            raise TimelineError('audit data unavailable')
        if c['scope_id'] not in self.scopes:
            return None
        return c

    def _filters(self, filters):
        if type(filters) is not dict or set(filters) - _FILTERS:
            raise ValueError('invalid filter')
        out = {}
        for k, v in filters.items():
            if type(v) is not str or len(v) > 64:
                raise ValueError('invalid filter')
            if not v:
                continue
            if k in ('start', 'end'):
                if not _TIME.fullmatch(v):
                    raise ValueError('invalid UTC time')
                from datetime import datetime
                try: datetime.strptime(v, '%Y-%m-%d %H:%M:%S')
                except ValueError: raise ValueError('invalid UTC time') from None
            elif k == 'decision':
                if v not in _DECISIONS: raise ValueError('invalid decision')
            elif not _SAFE_LABEL.fullmatch(v):
                raise ValueError('invalid filter')
            out[k] = v
        if out.get('start') and out.get('end') and out['start'] >= out['end']:
            raise ValueError('invalid time interval')
        return out

    def _seal(self, payload, session_key):
        import secrets
        with self._cursor_lock:
            now = time.monotonic()
            self._cursors = {k: v for k, v in self._cursors.items() if v[0] > now}
            if len(self._cursors) >= 1024:
                raise TimelineError('cursor capacity exceeded')
            token = secrets.token_urlsafe(32)
            self._cursors[token] = (now + 900, session_key, payload)
            return token

    def _unseal(self, token, session_key):
        if type(token) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{43}', token):
            raise ValueError('invalid cursor')
        with self._cursor_lock:
            stored = self._cursors.get(token)
            if stored is None or stored[0] <= time.monotonic() or not hmac.compare_digest(stored[1], session_key):
                raise ValueError('invalid cursor')
            return dict(stored[2])

    def _ref(self, request_id, session_key):
        return hmac.new(self._key, b'ref\0' + session_key.encode() + b'\0' + request_id.encode(), hashlib.sha256).hexdigest()

    def _remember(self, request_id, session_key):
        ref = self._ref(request_id, session_key)
        with self._cursor_lock:
            now = time.monotonic()
            if len(self._references) >= 10000:
                self._references = {k: v for k, v in self._references.items() if v[0] > now}
            key = (session_key, ref)
            if len(self._references) >= 10000 and key not in self._references:
                raise TimelineError('reference capacity exceeded')
            self._references[key] = (now + 900, request_id)
        return ref

    def _row(self, row, session_key):
        audit_id, req, action, stamp, decision, state, d_json, version, receipt, digest, decision_count = row
        if decision_count != 1: raise TimelineError('audit data unavailable')
        c = self._context(d_json)
        if c is None: return None
        if action not in _ACTIONS or decision not in _DECISIONS or state not in _STATES or not _TIME.fullmatch(stamp):
            raise TimelineError('audit data unavailable')
        if action == 'SUCCEEDED':
            try:
                parsed = json.loads(receipt)
                if version != 1 or canonical_receipt(parsed, request_id=req) != receipt or receipt_digest(receipt) != digest or state != 'SUCCEEDED':
                    raise ValueError()
            except (ValueError, TypeError): raise TimelineError('receipt unavailable') from None
        if action == 'DECIDED':
            outcome = {'allow': '允许待执行', 'deny': '策略拒绝',
                       'review': '需要审核未执行', 'restrict': '受限未执行'}[decision]
        elif action == 'EXECUTION_CLAIMED': outcome = '已申领'
        elif action == 'SUCCEEDED': outcome = '受控服务报告成功'
        elif action in ('UNKNOWN', 'RECOVERED_UNKNOWN'): outcome = '结果未知'
        elif action == 'FAILED': outcome = '执行失败'
        elif action == 'OPERATION_DUPLICATE': outcome = '重复请求未执行'
        else: outcome = '冲突请求未执行'
        return {'ref': self._ref(req, session_key), 'time': stamp, 'principal': self.aliases['principal'].get(c['principal_id'], '未记录'),
                'source': self.aliases['source'].get(c['source_id'], '未记录'),
                'action': self.aliases['action'].get(c['operation_kind'], '未记录'),
                'decision': decision, 'step': _ACTIONS[action], 'outcome': outcome}

    def _read(self, filters, session_key, cursor, limit, ref=None, target_request=None):
        if type(session_key) is not str or not 16 <= len(session_key) <= 256: raise ValueError('invalid session')
        f = self._filters(filters)
        if type(limit) is not int or not 1 <= limit <= 100: raise ValueError('invalid limit')
        if not self._slots.acquire(blocking=False): raise TimelineError('query capacity exceeded')
        con = None
        try:
            deadline = time.monotonic() + 1
            con = self._open()
            con.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
            con.execute('BEGIN')
            if con.execute('SELECT version FROM schema_meta').fetchall() != [(3,)]:
                raise TimelineError('audit data unavailable')
            _validate_existing_v3(con)
            if cursor:
                p = self._unseal(cursor, session_key)
                if set(p) != {'upper', 'last', 'scanned', 'filters', 'expires'} or p['filters'] != f:
                    raise ValueError('invalid cursor')
                upper, last, scanned = p['upper'], p['last'], p['scanned']
                if any(type(x) is not int or x < 0 for x in (upper, last, scanned)) or last > upper + 1 or scanned > 10000:
                    raise ValueError('invalid cursor')
            else:
                upper = con.execute('SELECT coalesce(max(audit_id),0) FROM audit_records').fetchone()[0]
                last, scanned = upper + 1, 0
            rows = con.execute('''WITH decisions AS (
                SELECT request_id,audit_id,
                       CASE WHEN length(details_json) <= 65536 THEN details_json END AS details_json,
                       count(*) OVER (PARTITION BY request_id) AS decision_count
                FROM audit_records WHERE action='DECIDED' AND audit_id<=?
                ) SELECT a.audit_id,a.request_id,a.action,a.created_at,r.decision,r.state,
                       d.details_json,t.receipt_version,
                       CASE WHEN length(t.receipt_json) <= 512 THEN t.receipt_json END,t.receipt_sha256,d.decision_count
                FROM audit_records a JOIN decisions d ON d.request_id=a.request_id
                JOIN security_requests r ON r.request_id=a.request_id
                LEFT JOIN tool_result_receipts t ON t.request_id=a.request_id
                WHERE d.audit_id>=? AND a.audit_id<=? AND a.audit_id<?
                AND (?='' OR a.created_at>=?) AND (?='' OR a.created_at<?)
                AND (? IS NULL OR a.request_id=?)
                ORDER BY a.audit_id DESC LIMIT ?''',
                (upper, self.audit_floor, upper, last, f.get('start',''), f.get('start',''),
                 f.get('end',''), f.get('end',''), target_request, target_request, 10001 - scanned))
            items, end, limited = [], False, False
            for row in rows:
                if time.monotonic() > deadline: raise TimelineError('query timed out')
                if scanned >= 10000: limited = True; break
                scanned += 1
                last = row[0]
                item = self._row(row, session_key)
                if item is None: continue
                if f.get('start') and item['time'] < f['start']: continue
                if f.get('end') and item['time'] >= f['end']: continue
                if any(item[k] != v for k, v in f.items() if k not in ('start', 'end')): continue
                if ref is not None and not hmac.compare_digest(item['ref'], ref): continue
                self._remember(row[1], session_key)
                items.append(item)
                if len(items) == limit: break
            else:
                end = True
            # If the page ends exactly at the overall scan budget, check one
            # further row to distinguish exhaustion from a truncated view.
            if scanned == 10000 and not end and not limited:
                if time.monotonic() > deadline:
                    raise TimelineError('query timed out')
                limited = next(rows, None) is not None
            next_cursor = None
            if not end and scanned < 10000:
                next_cursor = self._seal({'upper':upper,'last':last,'scanned':scanned,'filters':f,'expires':int(time.time())+900},session_key)
            if time.monotonic() > deadline: raise TimelineError('query timed out')
            return {'items':items, 'next_cursor':next_cursor, 'limited':limited, 'coverage':COVERAGE}
        except (sqlite3.Error, OSError, TypeError, SecurityStoreError, RecursionError) as exc:
            raise TimelineError('audit data unavailable') from exc
        finally:
            if con is not None: con.close()
            self._slots.release()

    def page(self, filters, session_key, cursor=None, limit=50):
        return self._read(filters, session_key, cursor, limit)

    def blocked_request(self, request_id, session_key):
        if type(request_id) is not str or not request_id:
            raise TimelineError('record unavailable')
        result = self._read({}, session_key, None, 2, target_request=request_id)
        rows = result['items']
        if (len(rows) != 1 or result['next_cursor'] or result['limited']
                or rows[0]['decision'] != 'deny' or rows[0]['step'] != _ACTIONS['DECIDED']):
            raise TimelineError('record unavailable')
        return result

    def detail(self, request_ref, session_key):
        if type(request_ref) is not str or not re.fullmatch('[0-9a-f]{64}', request_ref):
            raise ValueError('invalid reference')
        with self._cursor_lock:
            stored = self._references.get((session_key, request_ref))
            if stored is None or stored[0] <= time.monotonic():
                raise TimelineError('record unavailable')
            request_id = stored[1]
        result = self._read({}, session_key, None, 100, ref=request_ref, target_request=request_id)
        if not result['items']: raise TimelineError('record unavailable')
        return result
