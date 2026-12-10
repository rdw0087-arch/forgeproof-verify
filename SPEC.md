# ForgeProof™ Release Receipt — Format Specification v1

Schema identifier: `vitalis.forgeproof.receipt.v1`

A Release Receipt binds (a) what an audio file carries, as observed by a
ForgeProof™ check, to (b) what the artist asserts (credits, splits,
identifiers, AI disclosure), signed with the issuer's Ed25519 key, and
optionally carrying an RFC 3161 timestamp token over the signed body.

**What a receipt proves:** these exact bytes and these exact assertions
existed together when signed (and, with a token, no later than the
token's time).
**What it does not prove:** ownership, authorship, human creation,
copyright status, or how any distributor or store will treat the release.

## Envelope

```json
{
  "receipt":     { "...the body (below)..." },
  "body_sha256": "<sha256 hex of canonical_bytes(body)>",
  "signature": {
    "alg": "Ed25519",
    "public_key_b64url": "<raw Ed25519 public key, base64url, no padding>",
    "key_id": "<first 16 hex chars of sha256(raw public key)>",
    "sig_b64url": "<Ed25519 signature over canonical_bytes(body), base64url>",
    "signed_bytes": "canonical JSON of receipt (sorted keys, no spaces, ASCII escapes)"
  },
  "timestamp": null
}
```
With a timestamp, `timestamp` is an object carrying at least the RFC 3161
token data and `gen_time`. The browser verifier does **not** check the
token's signature; VERIFY.md gives the OpenSSL command that does.

## Body (minimum fields a verifier relies on)

| Field | Rule |
|---|---|
| `schema` | Exactly `vitalis.forgeproof.receipt.v1`; anything else is not a v1 receipt |
| `receipt_version` | Integer ≥ 1 |
| `previous_body_sha256` | `null` when `receipt_version` is 1; 64-char lowercase hex when > 1 (co-sign / supersede chain) |
| `issued_utc` | Issuer's claimed signing time, ISO 8601 UTC |
| `subject.file_sha256` | SHA-256 hex of the audio file the receipt is about (checked when a file is supplied) |
| `limits` | The receipt's own stated limits, carried in the signed body |

Bodies may carry additional observed/asserted sections; a verifier must
canonicalize and verify the body **as given**, never a reconstruction.

## Canonical form (normative)

Deterministic JSON, identical in the Python reference
(`reference/canonical.py`) and the browser verifier (`verify/verify.js`):

- Object keys sorted; no whitespace (`separators=(",", ":")`)
- ASCII only: non-ASCII escaped as `\uXXXX` (including DEL 0x7F and C1 controls)
- **No floats anywhere.** Integers only, within JS safe range (|n| ≤ 2⁵³−1)
- Keys must be strings

Any body that cannot be canonicalized under these rules is invalid, in
both implementations, by construction (`_assert_json_safe` / `canonicalize` throw).

## Integrity vs authenticity (normative)

- **Integrity** — body hash matches and the Ed25519 signature verifies
  against the public key *inside the envelope*. Always checked. This
  proves the contents have not changed since signing — nothing about who signed.
- **Authenticity** — additionally, the envelope's `key_id` **and** public
  key match an entry in the verifier's recognized-signer list
  (`KNOWN_SIGNERS`), the key is not revoked, and the receipt's date falls
  inside the key's validity window. Only then may a verifier say who signed.
- This package ships with an **empty** recognized-signer list, on purpose:
  it confirms integrity only, and says so in the UI. An issuer turns on
  authenticity by *publishing* their key_id and public key for users to pin.

## Verification procedure

1. Check `receipt.schema`.
2. Canonicalize the body; SHA-256 must equal `body_sha256`.
3. Verify the Ed25519 signature over the canonical bytes.
4. Check version-chain consistency (above).
5. If a signer list is pinned: recognition, revocation, validity window.
6. If an audio file is supplied: its SHA-256 must equal `subject.file_sha256`.
7. If a timestamp token is present: verify it out-of-band with OpenSSL (VERIFY.md).
