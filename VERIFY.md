# How to check a receipt packet

1. Open `verify/verify.html` in a current browser. Load `receipt.json` and,
   optionally, the audio file. It re-computes the hashes and checks the
   Ed25519 signature in the browser. Nothing is uploaded; the page works
   offline and its content-security policy forbids network calls
   (`connect-src 'none'`).
2. Read the result honestly:
   - **Integrity OK** = the file and the statements have not changed since signing.
   - **Signer not authenticated** = this copy of the verifier has no pinned
     signer list, so it cannot confirm *who* signed. Compare the key ID it
     shows with the key ID the issuer publishes.
3. Timestamp token (`receipt.tsr`, when the packet carries one) — the
   browser page does **not** check the token's signature. Full check with
   OpenSSL and the TSA's published certificates:

   ```
   openssl ts -verify -digest <body_sha256 from receipt.json> -in receipt.tsr -CAfile cacert.pem -untrusted tsa.crt
   ```

   FreeTSA certificates are published at freetsa.org (confirm the current
   files there). An RFC 3161 token from FreeTSA is an independent
   timestamp, not a qualified trust service.

`check_report_sha256` in a receipt = SHA-256 of the check report JSON with
the `path` and `release_card` keys removed, serialized with sorted keys
and no spaces — the canonical form defined in SPEC.md.
