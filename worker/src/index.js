// ForgeProof™ Release Receipt — hosted verification endpoint (staging build).
//
// Stateless Cloudflare Worker running the repo's proven verifier
// (verify/verify.js) unchanged: a receipt that verifies in the browser
// verifies identically here. Receipt bodies are processed in memory and
// never stored, logged, or queued. Audio is never uploaded to this
// endpoint; a caller may supply a locally computed file SHA-256 to check
// against the receipt's signed subject hash.
//
// Honest-claims boundary (SPEC.md, normative): a passing result proves the
// receipt bytes and assertions existed together when signed and have not
// changed. It does NOT prove ownership, authorship, human creation,
// copyright status, or distributor acceptance. The verdict vocabulary
// below keeps integrity and authenticity separate, as the spec requires.

import ForgeProofVerify from "../../verify/verify.js";
import { KNOWN_SIGNERS } from "./signers.js";
import { OPENAPI } from "./openapi.js";

ForgeProofVerify.KNOWN_SIGNERS = KNOWN_SIGNERS;

const SPEC_SCHEMA = "vitalis.forgeproof.receipt.v1";
const VERIFIER_BUILD = "forgeproof-verify-worker-0.1.0";
const MAX_BODY_BYTES = 256 * 1024; // receipts are small; cap well under Worker limits

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "access-control-allow-origin": "*",
};

function json(status, obj) {
  return new Response(JSON.stringify(obj), { status, headers: JSON_HEADERS });
}

function checkByName(res, name) {
  const c = (res.checks || []).find((x) => x.name === name);
  return c ? !!c.ok : false;
}

async function handleVerify(request, env) {
  // Optional rate limiting (binding configured in wrangler.toml).
  if (env && env.VERIFY_RL) {
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const { success } = await env.VERIFY_RL.limit({ key: ip });
    if (!success) return json(429, { error: "rate_limited" });
  }

  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) return json(413, { error: "request_too_large" });

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return json(400, { error: "invalid_json" });
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return json(400, { error: "expected_receipt_envelope_object" });
  }

  // The envelope is the request body itself; file_sha256 is an optional
  // sibling field (the caller's locally computed audio hash — the audio
  // itself is never sent). A wrapped { envelope, file_sha256 } is also
  // accepted for client convenience.
  let envelope = parsed;
  let fileSha = parsed.file_sha256;
  if (!parsed.receipt && parsed.envelope && typeof parsed.envelope === "object") {
    envelope = parsed.envelope;
  }
  if (fileSha !== undefined && fileSha !== null) {
    if (typeof fileSha !== "string" || !/^[0-9a-f]{64}$/.test(fileSha)) {
      return json(400, { error: "file_sha256_must_be_64_char_lowercase_hex" });
    }
  } else {
    fileSha = null;
  }

  let res;
  try {
    res = await ForgeProofVerify.verifyEnvelope(envelope, null);
  } catch {
    // Verification of a malformed envelope is a result, not a server error.
    return json(200, {
      schema_ok: false,
      body_hash_ok: false,
      signature_ok: false,
      version_chain_ok: false,
      signer: { key_id: null, recognized: false, revoked: null, in_validity_window: null, list_pinned: Object.keys(KNOWN_SIGNERS).length > 0 },
      file_hash_match: null,
      limits: null,
      timestamp: { present: false, gen_time: null, token_signature_checked: false },
      verdict: "invalid",
    });
  }

  const body = (envelope && envelope.receipt) || {};
  const schemaOk = checkByName(res, "Receipt schema");
  const bodyHashOk = checkByName(res, "Body hash matches");
  const signatureOk = checkByName(res, "Ed25519 signature");
  const versionChainOk = checkByName(res, "Version fields consistent");

  const signerInfo = res.signer || {};
  const listPinned = Object.keys(KNOWN_SIGNERS).length > 0;
  const recognized = signerInfo.recognized === true;
  const revoked = signerInfo.recognized == null && !listPinned
    ? null
    : signerInfo.revoked === true
      ? true
      : signerInfo.recognized == null
        ? null
        : false;
  const inWindow = signerInfo.withinValidity === undefined ? null : !!signerInfo.withinValidity;

  let fileHashMatch = null;
  if (fileSha) {
    const subjectHash = body && body.subject ? body.subject.file_sha256 : undefined;
    fileHashMatch = typeof subjectHash === "string" ? subjectHash === fileSha : false;
  }

  const integrityOk = schemaOk && bodyHashOk && signatureOk && versionChainOk && fileHashMatch !== false;
  let verdict = "invalid";
  if (integrityOk) {
    verdict = recognized && revoked !== true && inWindow !== false
      ? "integrity_ok_signer_recognized"
      : "integrity_ok_signer_unrecognized";
    if (revoked === true || inWindow === false) verdict = "invalid";
  }

  const ts = envelope && envelope.timestamp ? envelope.timestamp : null;
  return json(200, {
    schema_ok: schemaOk,
    body_hash_ok: bodyHashOk,
    signature_ok: signatureOk,
    version_chain_ok: versionChainOk,
    signer: {
      key_id: signerInfo.key_id || null,
      recognized,
      revoked,
      in_validity_window: inWindow,
      list_pinned: listPinned,
    },
    file_hash_match: fileHashMatch,
    limits: Array.isArray(body.limits) ? body.limits : null,
    timestamp: {
      present: !!ts,
      gen_time: ts && ts.gen_time ? ts.gen_time : null,
      // v1 posture, same as the browser verifier: the RFC 3161 token's
      // signature is NOT checked server-side. VERIFY.md documents the
      // OpenSSL path that checks it. Stated, never silently skipped.
      token_signature_checked: false,
    },
    verdict,
  });
}

function handleRoot() {
  return json(200, {
    service: "ForgeProof™ receipt verification",
    spec: SPEC_SCHEMA,
    what_this_does:
      "Checks the integrity of a signed ForgeProof™ Release Receipt: that its bytes and " +
      "assertions existed together when signed. It does not prove ownership, authorship, " +
      "human creation, copyright status, or distributor acceptance.",
    endpoints: {
      verify: "POST /api/receipt/verify/v1",
      signers: "GET /api/receipt/signers/v1",
      health: "GET /api/receipt/verify/v1/health",
      openapi: "GET /api/receipt/openapi.json",
    },
    spec_and_offline_verifier: "https://github.com/rdw0087-arch/forgeproof-verify",
  });
}

function handleSigners() {
  const signers = Object.entries(KNOWN_SIGNERS).map(([key_id, e]) => ({
    key_id,
    name: e.name || null,
    public_key_b64url: e.public_key_b64url || null,
    valid_from: e.valid_from || null,
    valid_until: e.valid_until || null,
    revoked: e.revoked === true,
  }));
  return json(200, { schema: SPEC_SCHEMA, count: signers.length, signers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, OPTIONS",
          "access-control-allow-headers": "content-type",
          "access-control-max-age": "86400",
        },
      });
    }

    try {
      if (path === "/" && request.method === "GET") {
        return handleRoot();
      }
      if (path === "/api/receipt/verify/v1") {
        if (request.method === "POST") return await handleVerify(request, env);
        if (request.method === "GET") {
          return json(405, { error: "method_not_allowed", hint: "POST a receipt envelope JSON body" });
        }
      }
      if (path === "/api/receipt/verify/v1/health" && request.method === "GET") {
        return json(200, { ok: true, spec: SPEC_SCHEMA, verifier_build: VERIFIER_BUILD });
      }
      if (path === "/api/receipt/signers/v1" && request.method === "GET") {
        return handleSigners();
      }
      if (path === "/api/receipt/openapi.json" && request.method === "GET") {
        return json(200, OPENAPI);
      }
      return json(404, { error: "not_found" });
    } catch {
      return json(500, { error: "internal_error" }); // no internals, ever
    }
  },
};
