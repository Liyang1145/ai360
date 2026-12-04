"""Read bounded artifacts for a sealed local demo."""
from hashlib import sha256
import stat


MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
DATABASE_NAME = 'compatibility.sqlite3'
FINAL_REPORT_NAME = 'final.json'
MAX_FINAL_REPORT_BYTES = 1024 * 1024


def dashboard_digest(database_sha256, final_report):
    """Bind the digest of the frozen SQLite database to the exact final report bytes."""
    return sha256(b'ai360-u01-dashboard-v1\0' + bytes.fromhex(database_sha256) + final_report).hexdigest()


def table_dashboard_digest(database_sha256, final_report, fmt, redact):
    """Bind the table mode to the exact bytes sealed for the audit viewer."""
    if fmt not in ('csv', 'tsv') or type(redact) is not bool:
        raise ValueError('invalid table dashboard mode')
    mode = b'review' if redact else b'original'
    domain = b'ai360-table-dashboard-v1\0' + fmt.encode('ascii') + b'\0' + mode + b'\0'
    return sha256(domain + bytes.fromhex(database_sha256) + final_report).hexdigest()


def read_final_report(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_FINAL_REPORT_BYTES
            or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError('final report must be a regular file of at most 1 MiB')
    with path.open('rb') as source:
        raw = source.read(MAX_FINAL_REPORT_BYTES + 1)
    if not 0 < len(raw) <= MAX_FINAL_REPORT_BYTES:
        raise ValueError('final report must contain at most 1 MiB')
    return raw


def read_snapshot(path):
    for suffix in ('-wal', '-journal'):
        sidecar = path.with_name(path.name + suffix)
        try:
            info = sidecar.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_size
                or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError('sealed database has a nonempty or invalid journal')

    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SNAPSHOT_BYTES
            or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError('sealed database must be a regular file of at most 16 MiB')
    with path.open('rb') as source:
        raw = source.read(MAX_SNAPSHOT_BYTES + 1)
    if len(raw) > MAX_SNAPSHOT_BYTES or not raw.startswith(b'SQLite format 3\x00'):
        raise ValueError('sealed database must be a valid SQLite file of at most 16 MiB')
    return raw
