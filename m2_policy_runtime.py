"""Controlled local runtime: one selected release per OS-lock lifetime."""
from __future__ import annotations

from contextlib import contextmanager
import threading

from m1_managed_browser import ManagedBrowserLab
from m2_application_admission import ApplicationCatalog, TargetBinding
from m2_policy_release import PolicyError, ReleaseStore


# If closing a running service fails, retain its lock in-process instead of
# allowing a new release while request or classifier cleanup is uncertain.
_UNCLOSED = []


@contextmanager
def running(root, store, upstream, sessions, targets, *, cleanup_timeout=10, input_scope=None, **browser_options):
    if (type(cleanup_timeout) not in (int, float) or
            not 0 < cleanup_timeout <= 10):
        raise PolicyError('invalid cleanup timeout')
    if input_scope is not None and (type(input_scope) is not str or
                                    input_scope not in ('text_only', 'text_and_txt', 'text_and_txt_csv', 'text_and_txt_tsv')):
        raise PolicyError('invalid input scope')
    if input_scope in ('text_only', 'text_and_txt', 'text_and_txt_tsv') and browser_options.get('csv_enabled', False) is not False:
        raise PolicyError('CSV conflicts with selected scope')
    if input_scope == 'text_and_txt_csv' and browser_options.get('csv_enabled') is not True:
        raise PolicyError('CSV capability must be explicitly enabled')
    if browser_options.get('tsv_enabled', False) is not (input_scope == 'text_and_txt_tsv'):
        raise PolicyError('TSV capability must match the selected scope')
    if input_scope != 'text_and_txt_tsv' and browser_options.get('tsv_redaction_enabled', False) is not False:
        raise PolicyError('TSV redaction conflicts with selected scope')
    if input_scope == 'text_only':
        if (browser_options.get('attachments_enabled', False) is not False or
                browser_options.get('attachment_redaction_enabled', False) is not False):
            raise PolicyError('attachment options conflict with text-only scope')
        browser_options['attachments_enabled'] = False
        browser_options['attachment_redaction_enabled'] = False
    else:
        if browser_options.get('attachments_enabled', True) is not True:
            raise PolicyError('attachment capability required')
        browser_options['attachments_enabled'] = True
    release_store = ReleaseStore(root)
    lock = release_store.lock()
    lock.__enter__()
    server = None
    thread = None
    started = False
    try:
        if 'catalog' in browser_options:
            raise PolicyError('catalog must come from active release')
        if (type(targets) is not dict or set(targets) != {'target-a', 'target-b'} or
                any(type(t) is not TargetBinding or t.target_id != name or
                    t.run_id != browser_options.get('run_id') for name, t in targets.items())):
            raise PolicyError('invalid fixed targets or run scope')
        entry = release_store.active_locked()
        # ApplicationCatalog independently checks each endpoint's live identity;
        # ManagedBrowserLab checks both attachment capabilities before serving.
        catalog = ApplicationCatalog(entry['catalog'], targets)
        server = ManagedBrowserLab(store, upstream, sessions, catalog=catalog, **browser_options)
        server.policy_activation = {'release_id': entry['release_id'], 'catalog_version': catalog.version,
                                    'catalog_digest': catalog.digest, 'status': 'activated'}
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .05}, daemon=False)
        thread.start()
        started = True
        yield server
    finally:
        if server is not None:
            complete = threading.Event()
            failures = []

            def cleanup():
                try:
                    if started:
                        server.shutdown()
                        thread.join()
                    server.server_close()
                except BaseException as exc:
                    failures.append(exc)
                finally:
                    complete.set()

            cleanup_thread = threading.Thread(target=cleanup, daemon=False,
                                              name='ai360-policy-cleanup')
            try:
                cleanup_thread.start()
                finished = complete.wait(cleanup_timeout)
            except BaseException as exc:
                _UNCLOSED.append((lock, server, thread, cleanup_thread))
                raise PolicyError('cleanup could not be verified; exit controlled process and verify cleanup') from exc
            if not finished or failures:
                # Even if cleanup later finishes, this process retains the lock.
                # No other publication may assume this lifecycle was closed.
                _UNCLOSED.append((lock, server, thread, cleanup_thread))
                raise PolicyError('cleanup incomplete; exit controlled process and verify cleanup')
            cleanup_thread.join()
        lock.__exit__(None, None, None)
