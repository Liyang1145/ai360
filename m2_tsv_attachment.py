"""Strict, bounded contact TSV with byte-preserving redaction."""
import base64
import csv
import hashlib
import io
from dataclasses import dataclass

from m2_csv_attachment import _contact_columns, _decode_contact_attachment, _validate_contact_output


TSV_REDACTED_FILENAME = 'redacted.tsv'


@dataclass(frozen=True)
class TsvAttachment:
    filename: str
    raw: bytes
    text: str
    sha256: str
    rows: tuple
    columns: tuple


def parse_tsv_attachment(filename, content_b64):
    return _parse_tsv(filename, content_b64, allow_resident_id=False)


def parse_tsv_redaction_source(filename, content_b64):
    return _parse_tsv(filename, content_b64, allow_resident_id=True)


def _parse_tsv(filename, content_b64, *, allow_resident_id):
    raw, text = _decode_contact_attachment(filename, content_b64, '.tsv')
    if '"' in text or '\r' in text.replace('\r\n', '') or any('\x80' <= c <= '\x9f' for c in text):
        raise ValueError('invalid TSV line, quote or control character')
    try:
        rows = tuple(map(tuple, csv.reader(io.StringIO(text, newline=''), delimiter='\t',
                                          quoting=csv.QUOTE_NONE, strict=True)))
    except csv.Error as exc:
        raise ValueError('invalid TSV row') from exc
    if not 2 <= len(rows) <= 101 or any(not row or any(len(cell) > 512 for cell in row) for row in rows):
        raise ValueError('invalid TSV rows')
    columns = _contact_columns(rows, minimum=2, format_name='TSV', allow_resident_id=allow_resident_id)
    return TsvAttachment(filename, raw, text, hashlib.sha256(raw).hexdigest(), rows, columns)


def redact_tsv_contacts(attachment):
    """Clear contact cells and omit the ID column, preserving other TSV content."""
    keep = tuple(index for index, column in enumerate(attachment.columns) if column != 'resident_id')
    if len(keep) < 2:
        raise ValueError('redacted TSV needs at least two columns')
    columns = tuple(attachment.columns[index] for index in keep)
    lines = io.StringIO(attachment.text, newline='')
    parts = []
    expected_rows = []
    removed = set()
    count = 0
    for row_index, (line, row) in enumerate(zip(lines, attachment.rows, strict=True)):
        cells = list(row)
        if row_index:
            for index, (column, value) in enumerate(zip(attachment.columns, row, strict=True)):
                if value and column in ('phone', 'email', 'resident_id'):
                    removed.add(value.casefold())
                    if column != 'resident_id':
                        cells[index] = ''
                        count += 1
        cells = tuple(cells[index] for index in keep)
        expected_rows.append(cells)
        # Quotes and embedded newlines are rejected by the parser, so a
        # literal tab join reproduces the original spelling of retained cells.
        line_content = '\t'.join(row)
        parts.append('\t'.join(cells) + line[len(line_content):])
    if not count and len(keep) == len(attachment.columns):
        raise ValueError('no contact cells to clear')
    candidate = ''.join(parts).encode('utf-8')
    output = parse_tsv_attachment(TSV_REDACTED_FILENAME, base64.b64encode(candidate).decode('ascii'))
    _validate_contact_output(output, expected_rows, columns, removed, 'TSV')
    return output, count
