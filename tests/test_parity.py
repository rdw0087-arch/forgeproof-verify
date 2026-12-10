"""Slice parity tests — stdlib Python + Node only, no production imports.

Proves:
1. reference/canonical.py and verify/verify.js canonicalize byte-for-byte.
2. The shipped valid fixture verifies in verify.js (with and without its audio file).
3. The tampered fixture FAILS in verify.js.
4. canonical.py rejects floats and JS-unsafe integers (the verifier would too).

Fixtures were signed with a THROWAWAY test key whose private half was
deleted after generation. They prove parity and tamper-failure, never
authenticity of any real receipt. See README.md.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))

import canonical as C  # noqa: E402

FIX = ROOT / "tests" / "fixtures"
VERIFY_JS = ROOT / "verify" / "verify.js"
RUNNER = ROOT / "tests" / "run_verify.js"

TRICKY = {
    "artist": "Beyoncé — “quotes” \\ back\\slash",
    "title": "Tab\tNew\nline \u0001 ctl \U0001F3B8 emoji \u2028 sep",
    "contributors": [{"name": "Zoë", "role": "écrivain", "share": "100"}],
    "statement": "</script><img src=x onerror=alert(1)>",
    "ints": [0, -1, 2**53 - 1, -(2**53 - 1)],
    "nested": {"b": [True, False, None], "a": {}},
}


def js_canonicalize(obj) -> bytes:
    src = (
        "const v=require(process.argv[1]);"
        "process.stdout.write(v.canonicalize(JSON.parse(process.argv[2])));"
    )
    p = subprocess.run(
        ["node", "-e", src, str(VERIFY_JS), json.dumps(obj)],
        capture_output=True, text=True, timeout=30,
    )
    if p.returncode != 0:
        raise AssertionError(f"node canonicalize failed: {p.stderr}")
    return p.stdout.encode("ascii")


def node_verify(env_path: Path, file_path: Path | None) -> dict:
    args = ["node", str(RUNNER), str(VERIFY_JS), str(env_path)]
    if file_path:
        args.append(str(file_path))
    p = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise AssertionError(f"node verify failed: {p.stderr}")
    return json.loads(p.stdout)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class Parity(unittest.TestCase):
    def test_canonical_matches_js_on_tricky(self):
        self.assertEqual(C.canonical_bytes(TRICKY), js_canonicalize(TRICKY))

    def test_canonical_matches_js_on_fixture_body(self):
        env = json.loads((FIX / "receipt-valid.json").read_text(encoding="utf-8"))
        self.assertEqual(C.canonical_bytes(env["receipt"]), js_canonicalize(env["receipt"]))
        self.assertEqual(C.sha256_hex(C.canonical_bytes(env["receipt"])), env["body_sha256"])

    def test_valid_fixture_verifies_with_audio(self):
        r = node_verify(FIX / "receipt-valid.json", FIX / "fixture-audio.bin")
        self.assertTrue(r["ok"], r)

    def test_valid_fixture_verifies_without_audio(self):
        r = node_verify(FIX / "receipt-valid.json", None)
        self.assertTrue(r["ok"], r)

    def test_tampered_fixture_fails(self):
        r = node_verify(FIX / "receipt-tampered.json", FIX / "fixture-audio.bin")
        self.assertFalse(r["ok"], r)


class CanonicalRejects(unittest.TestCase):
    def test_float_rejected(self):
        with self.assertRaises(C.ReceiptError):
            C.canonical_bytes({"x": 1.5})

    def test_unsafe_int_rejected(self):
        with self.assertRaises(C.ReceiptError):
            C.canonical_bytes({"x": 2**53})


if __name__ == "__main__":
    unittest.main()
