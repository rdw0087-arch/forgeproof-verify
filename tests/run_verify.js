// Test runner: load verify.js under Node and verify one envelope.
// Usage: node run_verify.js <verify.js> <envelope.json> [file-to-check]
// Prints the verifyEnvelope result as JSON on stdout.
const fs = require('fs');
const v = require(process.argv[2]);
const env = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
const file = process.argv[4] ? new Uint8Array(fs.readFileSync(process.argv[4])) : null;
v.verifyEnvelope(env, file)
  .then(r => { process.stdout.write(JSON.stringify(r)); })
  .catch(e => { process.stdout.write(JSON.stringify({ ok: false, error: String(e) })); });
