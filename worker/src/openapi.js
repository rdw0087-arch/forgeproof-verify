// OpenAPI 3.1 description of the hosted receipt verification endpoint.
// This document is the connector seed: MCP tooling, Zapier/Make, and the
// GitHub Action configure themselves from it.
export const OPENAPI = {
  openapi: "3.1.0",
  info: {
    title: "ForgeProof™ Release Receipt Verification API",
    version: "1.0.0",
    description:
      "Free, no-account verification of ForgeProof™ Release Receipts (schema vitalis.forgeproof.receipt.v1). " +
      "A passing result proves the receipt bytes and assertions existed together when signed and have not changed. " +
      "It does NOT prove ownership, authorship, human creation, copyright status, or distributor acceptance. " +
      "Audio is never uploaded to this API; a caller may supply a locally computed file SHA-256 for comparison " +
      "against the receipt's signed subject hash. Receipt bodies are processed in memory and are " +
      "never stored, logged, or queued by this service. Submit only receipts you are entitled to share.",
  },
  paths: {
    "/api/receipt/verify/v1": {
      post: {
        operationId: "verifyReceipt",
        summary: "Verify a Release Receipt envelope",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                description:
                  "The receipt envelope exactly as issued (receipt, body_sha256, signature, timestamp), " +
                  "plus an optional sibling file_sha256 (64-char lowercase hex) — the caller's locally " +
                  "computed SHA-256 of the audio file. A wrapped form { envelope, file_sha256 } is also accepted.",
              },
            },
          },
        },
        responses: {
          200: {
            description: "Verification result. A tampered or otherwise failing receipt is a 200 with verdict \"invalid\".",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    schema_ok: { type: "boolean" },
                    body_hash_ok: { type: "boolean" },
                    signature_ok: { type: "boolean" },
                    version_chain_ok: { type: "boolean" },
                    signer: {
                      type: "object",
                      properties: {
                        key_id: { type: ["string", "null"] },
                        recognized: { type: "boolean" },
                        revoked: { type: ["boolean", "null"] },
                        in_validity_window: { type: ["boolean", "null"] },
                        list_pinned: { type: "boolean" },
                      },
                    },
                    file_hash_match: { type: ["boolean", "null"], description: "null when no file_sha256 was supplied" },
                    limits: { type: ["array", "null"], description: "The receipt's own stated limits, echoed from the signed body" },
                    timestamp: {
                      type: "object",
                      properties: {
                        present: { type: "boolean" },
                        gen_time: { type: ["string", "null"] },
                        token_signature_checked: { type: "boolean", description: "Always false in v1; see VERIFY.md for the OpenSSL path" },
                      },
                    },
                    verdict: {
                      type: "string",
                      enum: ["integrity_ok_signer_recognized", "integrity_ok_signer_unrecognized", "invalid"],
                    },
                  },
                },
              },
            },
          },
          400: { description: "Malformed JSON, non-object body, or malformed file_sha256" },
          413: { description: "Request body too large" },
          429: { description: "Rate limited" },
        },
      },
    },
    "/api/receipt/signers/v1": {
      get: {
        operationId: "listSigners",
        summary: "The recognized-signer list this endpoint pins (may be empty: integrity-only mode)",
        responses: { 200: { description: "Signer list" } },
      },
    },
    "/api/receipt/verify/v1/health": {
      get: {
        operationId: "health",
        summary: "Liveness, spec version, verifier build",
        responses: { 200: { description: "Health" } },
      },
    },
  },
};
