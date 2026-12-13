// Parity + behavior tests for the hosted verify endpoint handler.
// Runs the Worker fetch handler directly in Node (no wrangler needed):
// the handler is a plain fetch function and verify.js runs on WebCrypto,
// which Node >= 20 provides. Run: npm test  (from worker/)
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..", "..");
const valid = JSON.parse(readFileSync(join(repo, "tests/fixtures/receipt-valid.json"), "utf8"));
const tampered = JSON.parse(readFileSync(join(repo, "tests/fixtures/receipt-tampered.json"), "utf8"));
const AUDIO_SHA256 = "fdfa6723bd735fbd018412ff7c885c87d32cb6551a301d1ce6dbf98f028828e2"; // sha256 of tests/fixtures/fixture-audio.bin, per repo test run 2026-12-12

const worker = (await import("../src/index.js")).default;

async function call(method, path, body) {
  const req = new Request("https://staging.example" + path, {
    method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
  });
  const res = await worker.fetch(req, {});
  return { status: res.status, json: await res.json().catch(() => null), headers: res.headers };
}

let passed = 0;
async function t(name, fn) {
  await fn();
  passed++;
  console.log("ok -", name);
}

// 1. Valid fixture: integrity passes, signer unrecognized (empty list), no file hash supplied.
await t("valid fixture -> integrity_ok_signer_unrecognized", async () => {
  const r = await call("POST", "/api/receipt/verify/v1", valid);
  assert.equal(r.status, 200);
  assert.equal(r.json.schema_ok, true);
  assert.equal(r.json.body_hash_ok, true);
  assert.equal(r.json.signature_ok, true);
  assert.equal(r.json.version_chain_ok, true);
  assert.equal(r.json.signer.key_id, "3c9820c4e507137c");
  assert.equal(r.json.signer.recognized, false);
  assert.equal(r.json.signer.list_pinned, false);
  assert.equal(r.json.file_hash_match, null);
  assert.ok(Array.isArray(r.json.limits), "limits echoed from signed body");
  assert.equal(r.json.timestamp.present, false);
  assert.equal(r.json.timestamp.token_signature_checked, false);
  assert.equal(r.json.verdict, "integrity_ok_signer_unrecognized");
  assert.equal(r.headers.get("cache-control"), "no-store");
});

// 2a. Valid fixture + correct locally computed file hash.
await t("valid fixture + correct file_sha256 -> file_hash_match true", async () => {
  const r = await call("POST", "/api/receipt/verify/v1", { ...valid, file_sha256: AUDIO_SHA256 });
  assert.equal(r.status, 200);
  assert.equal(r.json.file_hash_match, true);
  assert.equal(r.json.verdict, "integrity_ok_signer_unrecognized");
});

// 2b. Valid fixture + WRONG file hash -> invalid.
await t("valid fixture + wrong file_sha256 -> file_hash_match false, verdict invalid", async () => {
  const r = await call("POST", "/api/receipt/verify/v1", { ...valid, file_sha256: "0".repeat(64) });
  assert.equal(r.status, 200);
  assert.equal(r.json.file_hash_match, false);
  assert.equal(r.json.verdict, "invalid");
});

// 2c. Wrapped form { envelope, file_sha256 } also works.
await t("wrapped envelope form accepted", async () => {
  const r = await call("POST", "/api/receipt/verify/v1", { envelope: valid, file_sha256: AUDIO_SHA256 });
  assert.equal(r.status, 200);
  assert.equal(r.json.file_hash_match, true);
  assert.equal(r.json.verdict, "integrity_ok_signer_unrecognized");
});

// 3. Tampered fixture: hash + signature fail, verdict invalid (still HTTP 200).
await t("tampered fixture -> invalid", async () => {
  const r = await call("POST", "/api/receipt/verify/v1", tampered);
  assert.equal(r.status, 200);
  assert.equal(r.json.body_hash_ok, false);
  assert.equal(r.json.signature_ok, false);
  assert.equal(r.json.verdict, "invalid");
});

// 4a. Malformed JSON -> 400, no internals.
await t("malformed JSON -> 400", async () => {
  const r = await call("POST", "/api/receipt/verify/v1", "{not json");
  assert.equal(r.status, 400);
  assert.equal(r.json.error, "invalid_json");
});

// 4b. Float in body -> canonicalization failure is a verification result, never a 500.
await t("float in receipt body -> 200 invalid, not 500", async () => {
  const bad = JSON.parse(JSON.stringify(valid));
  bad.receipt.receipt_version = 1.5;
  const r = await call("POST", "/api/receipt/verify/v1", bad);
  assert.equal(r.status, 200);
  assert.equal(r.json.verdict, "invalid");
});

// 4c. Malformed file_sha256 -> 400.
await t("malformed file_sha256 -> 400", async () => {
  const r = await call("POST", "/api/receipt/verify/v1", { ...valid, file_sha256: "xyz" });
  assert.equal(r.status, 400);
});

// 5. Meta routes.
await t("health / signers / openapi / 405 / 404", async () => {
  const h = await call("GET", "/api/receipt/verify/v1/health");
  assert.equal(h.status, 200);
  assert.equal(h.json.ok, true);
  assert.equal(h.json.spec, "vitalis.forgeproof.receipt.v1");

  const s = await call("GET", "/api/receipt/signers/v1");
  assert.equal(s.status, 200);
  assert.equal(s.json.count, 0); // integrity-only launch posture

  const o = await call("GET", "/api/receipt/openapi.json");
  assert.equal(o.status, 200);
  assert.equal(o.json.openapi, "3.1.0");

  const m = await call("GET", "/api/receipt/verify/v1");
  assert.equal(m.status, 405);

  const n = await call("GET", "/nope");
  assert.equal(n.status, 404);

  const root = await call("GET", "/");
  assert.equal(root.status, 200);
  assert.equal(root.json.spec, "vitalis.forgeproof.receipt.v1");
  assert.ok(root.json.endpoints.verify.includes("/api/receipt/verify/v1"));
});

console.log(`\n${passed} test groups passed`);
