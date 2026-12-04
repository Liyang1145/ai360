"""Core 0.4-C2: strictly bounded, non-sensitive mock execution receipts.

Never inspect or persist the raw tool output here. The receipt is evidence that
our simulated runner returned, not a copy of its returned data.
"""
from __future__ import annotations

import hashlib
import json

RECEIPT_VERSION = 1
SUMMARY = 'Authorized simulated tool completed'


def canonical_receipt(receipt: object, *, request_id: str | None = None) -> str:
    if type(receipt) is not dict or set(receipt) != {
        'schema_version', 'request_id', 'result_kind', 'result_status', 'safe_summary'
    }:
        raise ValueError('unexpected receipt fields')
    if type(receipt['schema_version']) is not int or receipt['schema_version'] != RECEIPT_VERSION:
        raise ValueError('unsupported receipt version')
    identifier = receipt['request_id']
    if type(identifier) is not str or not 1 <= len(identifier) <= 128 or any(c.isspace() for c in identifier):
        raise ValueError('invalid receipt request ID')
    if request_id is not None and identifier != request_id:
        raise ValueError('receipt request mismatch')
    if receipt['result_kind'] != 'mock_operation' or receipt['result_status'] != 'completed':
        raise ValueError('unsupported receipt kind or status')
    if receipt['safe_summary'] != SUMMARY:
        raise ValueError('summary must be fixed and non-sensitive')
    text = json.dumps(receipt, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
    if len(text.encode('utf-8')) > 512:
        raise ValueError('receipt too large')
    return text


def safe_receipt(request_id: str) -> dict:
    receipt = {'schema_version': RECEIPT_VERSION, 'request_id': request_id,
               'result_kind': 'mock_operation', 'result_status': 'completed',
               'safe_summary': SUMMARY}
    canonical_receipt(receipt, request_id=request_id)
    return receipt


def receipt_digest(serialized: str) -> str:
    return hashlib.sha256(serialized.encode('utf-8')).hexdigest()
