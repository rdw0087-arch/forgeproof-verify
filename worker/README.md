# Hosted Receipt Verification Endpoint (Worker)

Stateless Cloudflare Worker that runs this repo's verifier (`../verify/verify.js`)
unchanged, server-side — so distributors, DSPs, label pipelines, and AI agents can
verify a ForgeProof™ Release Receipt without downloading code.

Scope of record: `hosted-receipt-verify-endpoint-scope-2026-12-12.md` (Dean's go
2026-12-12, staging first). This is a **different surface** from the WitnessForge™
Evidence Chain `/verify/v1/…` endpoints; namespaces never collide.

## Routes

| Route | What |
|---|---|
| `POST /api/receipt/verify/v1` | Body: the receipt envelope JSON, plus optional sibling `file_sha256` (the caller's locally computed audio hash — **audio is never uploaded**). Also accepts `{ envelope, file_sha256 }`. |
| `GET /api/receipt/signers/v1` | The recognized-signer list this endpoint pins (empty at launch = integrity-only, and responses say so). |
| `GET /api/receipt/verify/v1/health` | Liveness + spec version + verifier build. |
| `GET /api/receipt/openapi.json` | OpenAPI 3.1 — the connector seed for MCP / Zapier / GitHub Action. |

Verdict is one of `integrity_ok_signer_recognized` / `integrity_ok_signer_unrecognized` /
`invalid` — never a bare "valid". Integrity vs authenticity stay separate per SPEC.md;
a result never claims ownership, authorship, human creation, or distributor acceptance.
The RFC 3161 token's signature is **not** checked server-side in v1 (stated in every
response; VERIFY.md documents the OpenSSL path).

Privacy: receipt bodies are processed in memory — never stored, logged, or queued
by this service. Receipts can carry personal data (artist names and assertions);
submit only receipts you are entitled to share. This endpoint is a convenience,
never the only way to check a receipt — the offline verifier in this repo
(`verify/verify.html`) checks the same receipt with no network at all, and
VERIFY.md documents the OpenSSL path for the timestamp token.

## Develop / test

```bash
cd worker
npm test          # handler parity + behavior tests in Node (no wrangler needed)
npx wrangler deploy --dry-run   # bundle check
npx wrangler dev                # local dev server
npx wrangler deploy             # STAGING (workers_dev) — production route is separate
```

Parity rule: the valid fixture passes and the tampered fixture fails, identically to
the browser verifier and the Python reference (`tests/test_parity.py`).

## Gates before production

LawForge scan of response/docs wording · Dean's signer-key publication decision
(`src/signers.js` ships empty on purpose) · Dean's separate go for the production
route (`musicforge-ai.com/api/receipt/…`).
