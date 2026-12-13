// Recognized signers for the hosted verification endpoint.
//
// EMPTY on purpose at launch (same posture as verify/verify.js and SPEC.md
// §"Integrity vs authenticity"): with no pinned list the endpoint confirms
// INTEGRITY only and says so in every response. Authenticity turns on when
// the issuer's key is published here — that is Dean's separate decision
// (which key, validity window, revocation contact), never a code default.
//
// Entry shape (key_id -> entry), matching verify.js KNOWN_SIGNERS:
//   "1a2b3c4d5e6f7a8b": {
//     name: "ForgeProof™ (Vitalis Ventures)",
//     public_key_b64url: "<published raw Ed25519 public key, base64url>",
//     valid_from: "2026-01-01T00:00:00Z",
//     valid_until: null,
//     revoked: false
//   }
export const KNOWN_SIGNERS = {};
