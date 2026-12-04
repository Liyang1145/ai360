"""Bounded local policy release store and explicitly confirmed CLI.

The operator and local OS account are trusted. Hashes detect inconsistent
artifacts, not malicious administrators. Business SQLite is never touched.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time

from m2_policy_templates import ROLE_TEMPLATES, TEMPLATES, catalog_for, diff, rules_for


class PolicyError(RuntimeError):
    pass


class _NoPublishedRelease(PolicyError):
    pass


_ID = re.compile(r'release-[0-9a-f]{32}\Z')
_HASH = re.compile(r'[0-9a-f]{64}\Z')
_MAX = 16384
_MAX_CHAIN = 128
_TTL = 300


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate field')
        result[key] = value
    return result


def _reparse(path):
    st = path.lstat()
    return path.is_symlink() or bool(getattr(st, 'st_file_attributes', 0) & 0x400)


def _check_path(path, *, directory=False):
    path = Path(path).absolute()
    for part in reversed((path, *path.parents)):
        if _reparse(part):
            raise ValueError('redirected path')
    if directory and not path.is_dir():
        raise ValueError('invalid directory')
    if not directory and not path.is_file():
        raise ValueError('invalid file')
    return path


def _load(path):
    path = _check_path(path)
    with path.open('rb') as stream:
        raw = stream.read(_MAX + 1)
    if not raw or len(raw) > _MAX:
        raise ValueError('invalid file size')
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_object,
                     parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid constant')))
    if type(obj) is not dict:
        raise ValueError('object required')
    return obj, raw


def _pointer(obj):
    return (type(obj) is dict and set(obj) == {'release_id', 'sha256'} and
            type(obj['release_id']) is str and _ID.fullmatch(obj['release_id']) is not None and
            type(obj['sha256']) is str and _HASH.fullmatch(obj['sha256']) is not None)


class ReleaseStore:
    def __init__(self, root):
        try:
            self.root = _check_path(root, directory=True)
        except (OSError, ValueError, TypeError) as exc:
            raise PolicyError('invalid release root') from exc

    @contextmanager
    def lock(self, *, initializing=False):
        """Hold the stable OS lock on the same file for the complete operation."""
        stream = None
        acquired = False
        try:
            _check_path(self.root, directory=True)
            path = self.root / '.policy.lock'
            if initializing and not path.exists():
                try:
                    with path.open('xb') as created:
                        created.write(b'\0'); created.flush(); os.fsync(created.fileno())
                except FileExistsError:
                    pass
            _check_path(path)
            stream = path.open('r+b')
            if os.fstat(stream.fileno()).st_size != 1:
                raise ValueError('invalid lock file')
            stream.seek(0)
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired = True
            yield
        except PolicyError:
            raise
        except (OSError, ValueError, TypeError) as exc:
            raise PolicyError('policy store unavailable or busy') from exc
        finally:
            if stream is not None:
                if acquired:
                    try:
                        stream.seek(0)
                        if os.name == 'nt':
                            import msvcrt
                            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
                    finally:
                        stream.close()
                else:
                    stream.close()

    def initialize(self):
        # Do not create a lock file in a directory that already contains data.
        # The same condition is checked again while holding the stable lock.
        try:
            _check_path(self.root, directory=True)
            if next(self.root.iterdir(), None) is not None:
                raise PolicyError('release root is not empty')
        except PolicyError:
            raise
        except (OSError, ValueError, TypeError) as exc:
            raise PolicyError('release root unavailable') from exc
        with self.lock(initializing=True):
            if {p.name for p in self.root.iterdir()} != {'.policy.lock'}:
                raise PolicyError('release root is not empty')
            (self.root / 'releases').mkdir()
            # A durable, explicit empty selection distinguishes initial state
            # from a lost active pointer. Orphan release files are ignored.
            with (self.root / 'active.json').open('xb') as stream:
                stream.write(_canonical({'format': 1, 'state': 'empty'}))
                stream.flush(); os.fsync(stream.fileno())
            return {'initialized': True}

    def _root_binding(self):
        path = _check_path(self.root, directory=True)
        stat = path.stat()
        return _digest(_canonical({'path': os.path.normcase(str(path)), 'device': stat.st_dev, 'inode': stat.st_ino}))

    def _chain(self, *, allow_empty=False):
        _check_path(self.root / 'releases', directory=True)
        active = self.root / 'active.json'
        pointer, _ = _load(active)
        if pointer == {'format': 1, 'state': 'empty'} and type(pointer['format']) is int:
            if allow_empty:
                return None, []
            raise ValueError('active not selected')
        if not _pointer(pointer):
            raise ValueError('invalid active')
        initial = dict(pointer)
        seen = set()
        chain = []
        while pointer is not None:
            if not _pointer(pointer) or pointer['release_id'] in seen or len(chain) >= _MAX_CHAIN:
                raise ValueError('invalid history chain')
            seen.add(pointer['release_id'])
            entry, raw = _load(self.root / 'releases' / (pointer['release_id'] + '.json'))
            if _digest(raw) != pointer['sha256']:
                raise ValueError('history digest mismatch')
            if set(entry) != {'format', 'release_id', 'parent', 'template', 'catalog', 'published_at', 'mode', 'rollback_to', 'preview_digest'} or type(entry['format']) is not int or entry['format'] != 1:
                raise ValueError('invalid release')
            if entry['release_id'] != pointer['release_id'] or type(entry['template']) is not str or entry['template'] not in TEMPLATES:
                raise ValueError('invalid release identity')
            if _canonical(entry['catalog']) != _canonical(catalog_for(entry['template'], entry['release_id'])):
                raise ValueError('invalid release contents')
            if entry['parent'] is not None and not _pointer(entry['parent']):
                raise ValueError('invalid parent')
            if (type(entry['published_at']) is not int or entry['published_at'] < 0 or
                    type(entry['preview_digest']) is not str or not _HASH.fullmatch(entry['preview_digest']) or
                    entry['mode'] not in ('publish', 'rollback') or
                    (entry['mode'] == 'publish' and entry['rollback_to'] is not None) or
                    (entry['mode'] == 'rollback' and (type(entry['rollback_to']) is not str or not _ID.fullmatch(entry['rollback_to'])))):
                raise ValueError('invalid release metadata')
            chain.append(entry)
            pointer = entry['parent']
        for index, entry in enumerate(chain):
            if entry['mode'] == 'rollback' and not any(
                    old['release_id'] == entry['rollback_to'] and old['template'] == entry['template']
                    for old in chain[index + 1:]):
                raise ValueError('rollback source not in history')
        return initial, chain

    def active_locked(self):
        """Read active only while the caller owns lock()."""
        try:
            _, chain = self._chain()
            return dict(chain[0])
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            raise PolicyError('active release unavailable') from exc

    def preview(self, *, template=None, rollback_to=None):
        if (template is None) == (rollback_to is None):
            raise PolicyError('exactly one release selection required')
        # A single atomically read pointer references immutable release files.
        # Preview is read-only and may run while the service owns the lock.
        if True:
            try:
                active, chain = self._chain(allow_empty=True)
                if rollback_to is not None:
                    if type(rollback_to) is not str or not _ID.fullmatch(rollback_to):
                        raise ValueError('invalid rollback target')
                    found = next((item for item in chain if item['release_id'] == rollback_to), None)
                    if found is None:
                        raise ValueError('rollback target not in active history')
                    selected, mode = found['template'], 'rollback'
                else:
                    if type(template) is not str or template not in TEMPLATES:
                        raise ValueError('unknown template')
                    selected, mode = template, 'publish'
                changes = diff(chain[0]['template'], selected) if chain else [
                    {**item, 'before': None, 'after': item['action'], 'change': 'initial'}
                    for item in rules_for(selected)]
                if not chain:
                    changes = [{k: v for k, v in item.items() if k != 'action'} for item in changes]
                now = int(time.time())
                body = {'format': 1, 'root_binding': self._root_binding(), 'base': active,
                        'mode': mode, 'rollback_to': rollback_to, 'template': selected,
                        'rules': rules_for(selected), 'changes': changes, 'created_at': now, 'expires_at': now + _TTL}
                return {**body, 'preview_digest': _digest(_canonical(body))}
            except (OSError, ValueError, TypeError, RecursionError) as exc:
                raise PolicyError('preview unavailable') from exc

    def confirm(self, preview, *, confirm=False, expected_digest=None):
        if confirm is not True:
            raise PolicyError('explicit confirmation required')
        if type(expected_digest) is not str or not _HASH.fullmatch(expected_digest):
            raise PolicyError('independent preview digest required')
        with self.lock():
            try:
                keys = {'format', 'root_binding', 'base', 'mode', 'rollback_to', 'template',
                        'rules', 'changes', 'created_at', 'expires_at', 'preview_digest'}
                if type(preview) is not dict or set(preview) != keys or type(preview['format']) is not int or preview['format'] != 1:
                    raise ValueError('invalid preview')
                body = {k: v for k, v in preview.items() if k != 'preview_digest'}
                if (type(preview['preview_digest']) is not str or
                        preview['preview_digest'] != expected_digest or
                        preview['preview_digest'] != _digest(_canonical(body))):
                    raise ValueError('preview digest mismatch')
                now = int(time.time())
                if type(preview['created_at']) is not int or type(preview['expires_at']) is not int or preview['expires_at'] != preview['created_at'] + _TTL or not preview['created_at'] <= now < preview['expires_at']:
                    raise ValueError('preview expired')
                active, chain = self._chain(allow_empty=True)
                if preview['root_binding'] != self._root_binding() or preview['base'] != active:
                    raise ValueError('preview baseline changed')
                template = preview['template']
                if type(template) is not str or template not in TEMPLATES or preview['rules'] != rules_for(template):
                    raise ValueError('preview content changed')
                if preview['mode'] == 'publish':
                    if preview['rollback_to'] is not None:
                        raise ValueError('invalid publish selection')
                elif preview['mode'] == 'rollback':
                    if not any(item['release_id'] == preview['rollback_to'] and item['template'] == template for item in chain):
                        raise ValueError('invalid rollback selection')
                else:
                    raise ValueError('invalid mode')
                expected_changes = diff(chain[0]['template'], template) if chain else [
                    {'app_id': item['app_id'], 'target_id': item['target_id'], 'before': None,
                     'after': item['action'], 'change': 'initial'} for item in rules_for(template)]
                if preview['changes'] != expected_changes or len(chain) >= _MAX_CHAIN:
                    raise ValueError('preview differences invalid or chain full')
                release_id = 'release-' + secrets.token_hex(16)
                release = {'format': 1, 'release_id': release_id, 'parent': active,
                           'template': template, 'catalog': catalog_for(template, release_id),
                           'published_at': now, 'mode': preview['mode'], 'rollback_to': preview['rollback_to'],
                           'preview_digest': expected_digest}
                raw = _canonical(release)
                release_path = self.root / 'releases' / (release_id + '.json')
                with release_path.open('xb') as stream:
                    stream.write(raw); stream.flush(); os.fsync(stream.fileno())
                pointer = _canonical({'release_id': release_id, 'sha256': _digest(raw)})
                tmp = self.root / ('.active-' + secrets.token_hex(16) + '.tmp')
                with tmp.open('xb') as stream:
                    stream.write(pointer); stream.flush(); os.fsync(stream.fileno())
                os.replace(tmp, self.root / 'active.json')
                return {'release_id': release_id, 'template': template, 'catalog_version': release_id}
            except (OSError, ValueError, TypeError, RecursionError) as exc:
                raise PolicyError('release confirmation failed') from exc

    def status(self):
        """Describe the selected release; this does not assert it is running."""
        try:
            _, chain = self._chain(allow_empty=True)
            if not chain:
                return {'published': None, 'activation': 'not_observed'}
            item = chain[0]
            return {'published': {'release_id': item['release_id'], 'template': item['template'],
                                  'catalog_version': item['catalog']['version']},
                    'activation': 'not_observed'}
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            raise PolicyError('policy status unavailable') from exc

    def history(self):
        """Return only the active chain, never unreferenced orphan files."""
        try:
            _, chain = self._chain(allow_empty=True)
            return {'releases': [{k: item[k] for k in ('release_id', 'template', 'published_at',
                                                       'mode', 'rollback_to', 'preview_digest')}
                                 for item in chain]}
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            raise PolicyError('policy history unavailable') from exc


_IMPACT_NOTE = '预测采用选中模板和固定合成分类，仅供发布前核对。'
_ATTACHMENT_NOTE = '附件须通过格式校验、启用对应运行模式并满足接收端能力要求。'


def _impact_cases(rules, *, attachments):
    from m1_browser_lab import PRINCIPAL, TOOL, evaluate_submission_policy, is_restricted_classification
    from m1_text_classification import ClassificationOutcome
    from security_decision_service import evaluate_security_request

    if attachments:
        tool = 'submit_attachment'
        classifications = (
            ('txt', ClassificationOutcome.CLEAR, '普通 TXT'),
            ('txt', ClassificationOutcome.RESTRICTED, '显式受限标记'),
            ('csv', ClassificationOutcome.CLEAR, '普通 CSV'),
            ('csv', ClassificationOutcome.CONTACT_PHONE, '非空手机字段'),
            ('tsv', ClassificationOutcome.CLEAR, '普通 TSV'),
            ('tsv', ClassificationOutcome.CONTACT_PHONE, '非空手机字段'),
        )
    else:
        tool = TOOL
        classifications = (
            (None, ClassificationOutcome.CLEAR, '普通正文'),
            (None, ClassificationOutcome.RESTRICTED, '显式受限标记'),
            (None, ClassificationOutcome.GITHUB_PAT, '合成 GitHub 令牌'),
        )
    actions = {'allow': '允许', 'deny': '禁止'}
    labels = {
        'POLICY_DENY': '应用准入禁止',
        'PERMISSION_ALLOW': '应用准入允许',
        'PERMISSION_DENY': '应用准入禁止',
        'RISK_POLICY_ALLOW': '数据规则允许',
        'RISK_POLICY_DENY': '数据规则禁止',
    }
    cases = []
    for rule in rules:
        for attachment_format, classification, label in classifications:
            decision = evaluate_submission_policy(
                evaluate_security_request, PRINCIPAL, tool, rule['target_id'], rule['action'],
                restricted=is_restricted_classification(classification),
            )
            try:
                case = {
                    'app_id': rule['app_id'],
                    'target_id': rule['target_id'],
                    'classification': classification.name,
                    'classification_label': label,
                    'action': decision.decision,
                    'action_label': actions[decision.decision],
                    'reason_code': decision.reason_code,
                    'reason_label': labels[decision.reason_code],
                    'matched_rule_ids': list(decision.matched_rule_ids),
                    'matched_rule_labels': [labels[code] for code in decision.matched_rule_ids],
                }
            except KeyError as exc:
                raise PolicyError('unrecognized decision for fixed preview') from exc
            if attachment_format is not None:
                case['format'] = attachment_format
            cases.append(case)
    return cases


def _impact_preview(store, template, *, attachments=False):
    preview = store.preview(template=template)
    return {
        'template': template,
        'active_release': preview['base']['release_id'] if preview['base'] else None,
        'note': _IMPACT_NOTE + (_ATTACHMENT_NOTE if attachments else ''),
        'cases': _impact_cases(preview['rules'], attachments=attachments),
    }


def _impact_compare(store, from_template, *, to_release=None):
    if to_release is not None:
        history = store.history()['releases']
        target = next((entry for entry in history if entry['release_id'] == to_release), None)
        if target is None:
            raise PolicyError('rollback target not in active history')
        published = history[0]
        from_template = published['template']
        to_template = target['template']
        note = ('起点和目标来自同一次校验的发布历史。运行服务是否已激活该版本需另行核实。'
                '决定回滚时，请重新生成回滚预览并核对基线和所选版本。')
    else:
        published = store.status()['published']
        if from_template is None:
            if published is None:
                raise _NoPublishedRelease
            from_template = published['template']
            note = '起点来自读取时校验的已发布模板，终点为拟切换模板。运行服务是否已激活该版本需另行核实。'
        else:
            note = '起点和终点均为假设模板，发布版本字段仅记录读取时的已发布选择。'
        to_template, = (template for template in TEMPLATES if template != from_template)
    source_rules = rules_for(from_template)
    destination_rules = rules_for(to_template)
    identity_fields = ('app_id', 'target_id', 'format', 'classification', 'classification_label')
    summary = dict(changed=0, still_denied=0, still_allowed=0, still_denied_reason_changed=0)
    cases = []
    for attachments in (False, True):
        source = _impact_cases(source_rules, attachments=attachments)
        destination = _impact_cases(destination_rules, attachments=attachments)
        for before, after in zip(source, destination, strict=True):
            if any(before.get(field) != after.get(field) for field in identity_fields):
                raise PolicyError('inconsistent fixed comparison case')
            if before['action'] != after['action']:
                change = 'changed'
                label = f"{before['action_label']}变为{after['action_label']}"
            elif before['action'] == 'allow':
                change, label = 'still_allowed', '持续允许'
            else:
                change, label = 'still_denied', '持续禁止'
                if before['reason_code'] != after['reason_code']:
                    summary['still_denied_reason_changed'] += 1
                    label = '持续禁止，主原因变化'
            summary[change] += 1
            cases.append({
                **{field: before[field] for field in identity_fields if field in before},
                'format': before.get('format', 'text'),
                'before': {field: value for field, value in before.items() if field not in identity_fields},
                'after': {field: value for field, value in after.items() if field not in identity_fields},
                'change': change,
                'change_label': label,
            })
    result = {
        'active_release': published['release_id'] if published else None,
        'active_template': published['template'] if published else None,
        'from_template': from_template,
        'to_template': to_template,
        'note': note + _IMPACT_NOTE + _ATTACHMENT_NOTE,
        'summary': summary,
        'summary_label': ('处置变化{changed}项，持续允许{still_allowed}项，'
                          '持续禁止{still_denied}项，其中主原因变化{still_denied_reason_changed}项。').format(**summary),
        'cases': cases,
    }
    if to_release is not None:
        result['target_release'] = to_release
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='受信本机策略模板发布')
    parser.add_argument('--root', required=True)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('init')
    commands.add_parser('status')
    commands.add_parser('history')
    preview = commands.add_parser('preview'); preview.add_argument('--template', required=True, choices=TEMPLATES)
    role_lines = []
    action_labels = {'allow': '允许', 'deny': '禁止'}
    for role, (label, template) in ROLE_TEMPLATES.items():
        rules = '，'.join(f"{rule['app_id']} {action_labels[rule['action']]}" for rule in rules_for(template))
        role_lines.append(f'{role}  {label}  {rules}')
    role_preview = commands.add_parser(
        'role-preview', help='按合成岗位预览应用准入',
        epilog='\n'.join(role_lines), formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    role_preview.add_argument('--role', action='append', required=True, choices=ROLE_TEMPLATES)
    impact_preview = commands.add_parser(
        'impact-preview', help='只读预览应用准入和数据规则的组合结果', allow_abbrev=False,
    )
    impact_preview.add_argument('--template', action='append', required=True, choices=TEMPLATES)
    impact_preview.add_argument('--attachments', action='store_true', help='一次预览 TXT、CSV、TSV 原件')
    impact_compare = commands.add_parser(
        'impact-compare', help='一次对照模板切换或回滚下正文和附件的预期处置', allow_abbrev=False,
    )
    comparison_mode = impact_compare.add_mutually_exclusive_group(required=True)
    comparison_mode.add_argument('--from-template', action='append', choices=TEMPLATES,
                                 help='作为起点的假设模板')
    comparison_mode.add_argument('--from-published', action='count',
                                 help='使用读取时已发布的模板作为起点')
    comparison_mode.add_argument('--to-release', action='append', metavar='RELEASE_ID',
                                 help='对照当前发布与活动历史链中的指定版本')
    rollback = commands.add_parser('rollback-preview'); rollback.add_argument('--release', required=True)
    confirm = commands.add_parser('confirm'); confirm.add_argument('--preview-file', required=True); confirm.add_argument('--expected-digest', required=True); confirm.add_argument('--confirm', action='store_true')
    args = parser.parse_args(argv)
    if args.command == 'role-preview' and len(args.role) != 1:
        role_preview.error('--role 只能提供一次')
    if args.command == 'impact-preview' and len(args.template) != 1:
        impact_preview.error('--template 只能提供一次')
    if args.command == 'impact-compare':
        if args.from_template and len(args.from_template) != 1:
            impact_compare.error('--from-template 只能提供一次')
        if args.from_published and args.from_published != 1:
            impact_compare.error('--from-published 只能提供一次')
        if args.to_release and len(args.to_release) != 1:
            impact_compare.error('--to-release 只能提供一次')
    try:
        store = ReleaseStore(args.root)
        if args.command == 'init': result = store.initialize()
        elif args.command == 'status': result = store.status()
        elif args.command == 'history': result = store.history()
        elif args.command == 'preview': result = store.preview(template=args.template)
        elif args.command == 'role-preview':
            _, template = ROLE_TEMPLATES[args.role[0]]
            result = store.preview(template=template)
        elif args.command in ('impact-preview', 'impact-compare'):
            if args.command == 'impact-preview':
                result = _impact_preview(store, args.template[0], attachments=args.attachments)
            else:
                result = _impact_compare(
                    store, args.from_template[0] if args.from_template else None,
                    to_release=args.to_release[0] if args.to_release else None,
                )
            output = json.dumps(result, ensure_ascii=False, separators=(',', ':'))
            if not sys.stdout.isatty() and sys.stdout.encoding not in (None, 'utf-8'):
                sys.stdout.reconfigure(encoding='utf-8')
            print(output)
            return 0
        elif args.command == 'rollback-preview': result = store.preview(rollback_to=args.release)
        else:
            value, _ = _load(args.preview_file)
            result = store.confirm(value, confirm=args.confirm, expected_digest=args.expected_digest)
        print(json.dumps(result, ensure_ascii=True, separators=(',', ':')))
        return 0
    except _NoPublishedRelease:
        print('no policy template published; use --from-template for a hypothetical comparison', file=sys.stderr)
        return 1
    except (PolicyError, OSError, ValueError, TypeError, RecursionError):
        print('policy operation unavailable', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
