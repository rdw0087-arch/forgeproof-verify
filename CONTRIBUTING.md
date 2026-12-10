# Contributing

## The drift rule (read first)
`verify/verify.js`, `verify/verify.html`, and the logic in
`reference/canonical.py` are extracted from the private ForgeProof™
production repo (see `UPSTREAM.json`). **Do not fix them here.** A defect
in the verifier is fixed upstream first; the slice is then re-cut and
`UPSTREAM.json` hashes are updated in the same change. PRs that edit the
extracted files directly will be asked to move upstream.

Contributions that belong here: SPEC.md clarifications, tests, fixtures,
documentation, CI, and the slice-native files.

## Ground rules
- No banned claims in copy or code: never state a receipt proves human
  creation, ownership, or platform acceptance. Evidence language only —
  "these bytes and these statements existed together when signed."
- Fixtures are signed with throwaway keys only; private halves are never
  committed and are deleted at generation.
- Every Forge-family name carries ™ in new copy (ForgeProof™,
  ForgeMaster™, ForgePrint™), never ®. Release Receipt carries no ™.

## Workflow
1. Branch from the default branch.
2. A test must fail on the defect before the fix, and pass after it.
3. Run before pushing: `python3 -B -m unittest discover -s tests`
4. CI must be green before merge.
5. Sign off commits (`git commit -s`) — your sign-off states you wrote
   the change or have the right to submit it.

## Versioning & releases
Releases are tagged `vX.Y.Z` (semver) with notes listing added / changed /
fixed, and the upstream commit the slice was cut from.
