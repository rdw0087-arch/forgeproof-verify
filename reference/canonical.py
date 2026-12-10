"""Reference implementation of ForgeProof(TM) Release Receipt canonicalization.

Extracted verbatim (logic) from forgeproof-production receipt.py
(canonical_bytes, _assert_json_safe, sha256_hex) at upstream commit
609040cc088aa20767e240a2e315fdc857970fbd. See UPSTREAM.json.

Deterministic JSON: sorted keys, no spaces, ASCII escapes, no floats,
JS-safe integers only. verify/verify.js reproduces this byte-for-byte;
tests/test_parity.py proves it on the shipped fixtures.

A receipt proves these exact bytes and these exact assertions existed
together when signed. It does not prove ownership, authorship or human
creation. See SPEC.md.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

RECEIPT_SCHEMA = "vitalis.forgeproof.receipt.v1"

SAFE_INT_MAX = 2**53 - 1  # JS Number.MAX_SAFE_INTEGER; the browser verifier cannot represent more


class ReceiptError(ValueError):
    """Invalid receipt input or envelope."""


def _assert_json_safe(obj: Any, where: str = "receipt") -> None:
    """Reject anything the browser verifier would canonicalize differently.

    Floats and non-string keys are out, and integers must fit JS's safe range so a
    body that signs and verifies in Python also signs and verifies in web/verify.js.
    """
    if isinstance(obj, bool):
        return
    if isinstance(obj, float):
        raise ReceiptError(f"float not allowed in signed body at {where}")
    if isinstance(obj, int):
        if abs(obj) > SAFE_INT_MAX:
            raise ReceiptError(f"integer out of JS-safe range at {where}")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ReceiptError(f"non-string key at {where}")
            _assert_json_safe(v, f"{where}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _assert_json_safe(v, f"{where}[{i}]")


def canonical_bytes(obj: Any) -> bytes:
    """Deterministic JSON: sorted keys, no spaces, ASCII escapes, no floats, JS-safe ints.

    web/verify.js reproduces this byte-for-byte.
    """
    _assert_json_safe(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
