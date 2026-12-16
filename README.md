# ForgeProof™ Receipt Verifier (public slice)

[![CodeRabbit Pull Request Reviews](https://img.shields.io/coderabbit/prs/github/rdw0087-arch/forgeproof-verify?style=flat-square&logo=coderabbit&label=CodeRabbit%20Reviews&color=FF570A)](https://coderabbit.ai)

Verify a ForgeProof™ **Release Receipt** without trusting a Vitalis server:
the verifier runs entirely in your browser, offline, and uploads nothing.

- **Spec:** [SPEC.md](SPEC.md) — receipt format v1 (`vitalis.forgeproof.receipt.v1`)
- **Verifier:** `verify/verify.html` + `verify/verify.js` — open the HTML file in a current browser, load `receipt.json`, optionally add the audio file
- **Reference code:** `reference/canonical.py` — the canonicalization the signature is computed over
- **How to check a packet, including the timestamp token:** [VERIFY.md](VERIFY.md)

A valid receipt shows that these exact bytes and these statements existed
together when signed. **It does not prove ownership, authorship or human
creation**, and it is not a store decision or legal advice.

## Integrity ≠ authenticity

This verifier always checks **integrity** (nothing changed since signing).
It confirms **who** signed only if you pin the issuer's published key in
`KNOWN_SIGNERS` (see SPEC.md) — it ships empty, and the page says
"signer not authenticated" until you do. Compare the key ID shown with
the key ID the issuer publishes.

## Run the tests

```bash
python3 -B -m unittest discover -s tests   # needs Node on PATH for the JS parity tests
```

The fixtures in `tests/fixtures/` were signed with a **throwaway test key**
(private half deleted after generation). They prove the Python and JS
canonical forms agree byte-for-byte and that tampering fails — never the
authenticity of any real receipt.

## Where this comes from

This is the public slice of ForgeProof™ (Vitalis Ventures LLC), extracted
from the private production repo under the drift rule in `UPSTREAM.json`:
fixes land upstream first, then the slice is re-cut and its hashes updated.
The receipt-signing code is **not** in this repo and never will be.

## License

Apache-2.0 — see [LICENSE](LICENSE). ForgeProof™, ForgeMaster™ and
ForgePrint™ are trademarks of Vitalis Ventures LLC; the license does not
grant trademark rights.
