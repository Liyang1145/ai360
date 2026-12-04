"""Immutable startup configuration for local application admission."""
from dataclasses import dataclass, field
import hashlib
import base64
import json
import re
from types import MappingProxyType
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
from urllib.error import HTTPError
from agent_request import valid_id


def tsv_capability(run_id, target_id):
    return {'run_id': run_id, 'target_id': target_id, 'tsv_attachment_version': 1}


@dataclass(frozen=True)
class TargetBinding:
    target_id: str
    endpoint: str
    run_id: str
    auth_key: str = field(repr=False)

    def _request(self, path, payload=None):
        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        def unique_pairs(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate capability field')
                result[key] = value
            return result
        url = self.endpoint[:-len('/receive')] + path
        data = None if payload is None else json.dumps(payload, separators=(',', ':')).encode('utf-8')
        headers = {'X-AI360-Key': self.auth_key}
        if data is not None:
            headers['Content-Type'] = 'application/json'
        request = Request(url, data=data, headers=headers, method='GET' if data is None else 'POST')
        try:
            with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=2) as response:
                raw = response.read(4097)
                if response.status != 200 or len(raw) > 4096:
                    return None
                if path in ('/csv-capabilities', '/tsv-capabilities'):
                    return json.loads(raw, object_pairs_hook=unique_pairs)
                return json.loads(raw)
        except HTTPError as exc:
            exc.close()
            return None
        except Exception:
            return None

    def verify_identity(self):
        return self._request('/identity') == {'run_id': self.run_id, 'target_id': self.target_id}

    def __call__(self, operation, text):
        if not self.verify_identity():
            return False
        result = self._request('/receive', {'run_id': self.run_id, 'target_id': self.target_id,
                                            'operation': operation, 'text': text})
        return result == {'run_id': self.run_id, 'target_id': self.target_id, 'operation': operation}

    def verify_attachment_capability(self):
        if not self.verify_identity():
            return False
        result = self._request('/capabilities')
        return (type(result) is dict and type(result.get('attachment_version')) is int and
                result == {'run_id': self.run_id, 'target_id': self.target_id, 'attachment_version': 1})

    def verify_csv_capability(self):
        if not self.verify_identity():
            return False
        result = self._request('/csv-capabilities')
        return (type(result) is dict and type(result.get('csv_attachment_version')) is int and
                result == {'run_id': self.run_id, 'target_id': self.target_id, 'csv_attachment_version': 1})

    def verify_tsv_capability(self):
        if not self.verify_identity():
            return False
        result = self._request('/tsv-capabilities')
        return (type(result) is dict and type(result.get('tsv_attachment_version')) is int
                and result == tsv_capability(self.run_id, self.target_id))

    def send_attachment(self, operation, attachment):
        if not self.verify_attachment_capability():
            return False
        from m2_csv_attachment import CsvAttachment
        from m2_tsv_attachment import TsvAttachment
        if type(attachment) is CsvAttachment and not self.verify_csv_capability():
            return False
        if type(attachment) is TsvAttachment and not self.verify_tsv_capability():
            return False
        result = self._request('/receive-attachment', {
            'run_id': self.run_id, 'target_id': self.target_id, 'operation': operation,
            'filename': attachment.filename, 'content_b64': base64.b64encode(attachment.raw).decode('ascii')})
        return (type(result) is dict and type(result.get('length')) is int and
                result == {'run_id': self.run_id, 'target_id': self.target_id, 'operation': operation,
                           'length': len(attachment.raw), 'sha256': attachment.sha256})


@dataclass(frozen=True)
class Application:
    app_id: str
    display_name: str
    target_id: str
    action: str
    target: TargetBinding


class ApplicationCatalog:
    __slots__ = ('_version', '_digest', '_apps', '_sealed')

    def __setattr__(self, name, value):
        if getattr(self, '_sealed', False):
            raise AttributeError('catalog is frozen')
        object.__setattr__(self, name, value)

    def __init__(self, config, targets):
        if type(config) is not dict or set(config) != {'format_version', 'version', 'apps'} or type(config['format_version']) is not int or config['format_version'] != 1 or not valid_id(config['version']):
            raise ValueError('invalid catalog')
        if type(config['apps']) is not list or not config['apps'] or type(targets) is not dict or not targets:
            raise ValueError('invalid catalog entries')
        bindings = {}
        endpoints = set()
        for key, binding in targets.items():
            if (type(binding) is not TargetBinding or not valid_id(key) or key != binding.target_id or
                type(binding.endpoint) is not str or not valid_id(binding.run_id) or
                type(binding.auth_key) is not str or not binding.auth_key or len(binding.auth_key) > 256 or
                any(ord(ch) < 33 or ord(ch) > 126 for ch in binding.auth_key)):
                raise ValueError('invalid target binding')
            match = re.fullmatch(r'http://127\.0\.0\.1:([1-9][0-9]{0,4})/receive', binding.endpoint)
            if not match or int(match.group(1)) > 65535 or binding.endpoint in endpoints:
                raise ValueError('invalid target endpoint')
            if not binding.verify_identity():
                raise ValueError('target identity unavailable')
            endpoints.add(binding.endpoint)
            bindings[key] = binding
        apps = {}
        used = set()
        for entry in config['apps']:
            if type(entry) is not dict or set(entry) != {'app_id', 'display_name', 'target_id', 'action'}:
                raise ValueError('invalid application')
            app_id, name, target_id, action = (entry[k] for k in ('app_id', 'display_name', 'target_id', 'action'))
            if (not valid_id(app_id) or type(name) is not str or not name.strip() or len(name) > 128 or
                not valid_id(target_id) or target_id not in bindings or target_id in used or
                app_id in apps or action not in ('allow', 'deny')):
                raise ValueError('invalid application binding')
            used.add(target_id)
            apps[app_id] = Application(app_id, name, target_id, action, bindings[target_id])
        if used != set(bindings):
            raise ValueError('unused target binding')
        canonical = {'format_version': 1, 'version': config['version'], 'apps': [
            {'app_id': a.app_id, 'display_name': a.display_name, 'target_id': a.target_id,
             'action': a.action, 'endpoint': a.target.endpoint, 'run_id': a.target.run_id}
            for a in sorted(apps.values(), key=lambda x: x.app_id)]}
        self._version = config['version']
        self._digest = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()
        self._apps = MappingProxyType(apps)
        self._sealed = True

    @property
    def version(self): return self._version
    @property
    def digest(self): return self._digest
    @property
    def apps(self): return tuple(self._apps.values())
    def resolve(self, app_id):
        if type(app_id) is not str:
            return None
        return self._apps.get(app_id)
