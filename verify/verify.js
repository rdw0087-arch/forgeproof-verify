/* ForgeProof receipt verifier. Runs offline. No network: the page CSP sets connect-src 'none'.
   canonicalize() must match receipt.canonical_bytes() in Python byte-for-byte. */
(function (root) {
  "use strict";

  // Recognized signers. EMPTY by default: a fresh page confirms integrity only and says so.
  // To let this page confirm authenticity, paste the issuer's PUBLISHED key here, e.g.:
  //   KNOWN_SIGNERS["1a2b3c4d5e6f7a8b"] = { name: "ForgeProof™ (Vitalis Ventures)",
  //     public_key_b64url: "<the public_key_b64url the issuer publishes>",
  //     valid_from: "2026-01-01T00:00:00Z", valid_until: null, revoked: false };
  // key_id is sha256(raw public key)[:16]; a receipt is "recognized" only when its key_id is
  // listed AND its public key matches the listed one AND the Ed25519 signature is valid, so
  // only the real private-key holder can produce a recognized receipt.
  // valid_from / valid_until bound the key's validity window (a receipt whose date falls
  // outside it is labelled distinctly); revoked: true means the key is withdrawn and any
  // receipt from it is labelled revoked. The receipt's date is the timestamp token's
  // gen_time when one is present, else the signed issued_utc (the signer's claimed date:
  // the window only bounds exposure for timestamped receipts).
  var KNOWN_SIGNERS = {};

  function escapeString(s) {
    // JSON.stringify handles quotes, backslash and control characters the same way as
    // Python json.dumps(ensure_ascii=True); then escape 0x7F (DEL) and everything above as \uXXXX.
    return JSON.stringify(s).replace(/[\u007f-￿]/g, function (c) {
      return "\\u" + ("0000" + c.charCodeAt(0).toString(16)).slice(-4);
    });
  }

  function canonicalize(v) {
    if (v === null) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (typeof v === "number") {
      if (!Number.isInteger(v) || !Number.isSafeInteger(v)) throw new Error("non-integer number in receipt");
      return String(v);
    }
    if (typeof v === "string") return escapeString(v);
    if (Array.isArray(v)) return "[" + v.map(canonicalize).join(",") + "]";
    if (typeof v === "object") {
      return "{" + Object.keys(v).sort().map(function (k) {
        return escapeString(k) + ":" + canonicalize(v[k]);
      }).join(",") + "}";
    }
    throw new Error("unsupported value in receipt");
  }

  function asciiBytes(s) {
    var out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c > 0x7f) throw new Error("canonical form must be ASCII");
      out[i] = c;
    }
    return out;
  }

  function hex(buf) {
    return Array.prototype.map.call(new Uint8Array(buf), function (b) {
      return ("0" + b.toString(16)).slice(-2);
    }).join("");
  }

  function b64urlDecode(s) {
    s = String(s).replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = typeof atob === "function" ? atob(s) : Buffer.from(s, "base64").toString("binary");
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function subtle() {
    var c = (typeof crypto !== "undefined" && crypto) || (root && root.crypto);
    if (!c || !c.subtle) throw new Error("This browser has no Web Crypto. Use a current Chrome, Edge, Firefox or Safari.");
    return c.subtle;
  }

  async function sha256Hex(bytes) {
    return hex(await subtle().digest("SHA-256", bytes));
  }

  async function verifyEnvelope(env, fileBytes) {
    var checks = [];
    var info = [];
    function add(name, ok, detail) { checks.push({ name: name, ok: ok, detail: detail || "" }); }
    function note(name, detail) { info.push({ name: name, detail: detail || "" }); }
    var body = env && env.receipt;
    if (!body || body.schema !== "vitalis.forgeproof.receipt.v1") {
      add("Receipt schema", false, "Not a ForgeProof™ receipt v1.");
      return { ok: false, checks: checks };
    }
    add("Receipt schema", true, body.schema);
    var data;
    try {
      data = asciiBytes(canonicalize(body));
    } catch (e) {
      add("Canonical form", false, String(e.message || e));
      return { ok: false, checks: checks };
    }
    var digest = await sha256Hex(data);
    add("Body hash matches", digest === env.body_sha256, digest);
    var sig = env.signature || {};
    var sigOk = false;
    try {
      var key = await subtle().importKey("raw", b64urlDecode(sig.public_key_b64url), { name: "Ed25519" }, false, ["verify"]);
      sigOk = await subtle().verify({ name: "Ed25519" }, key, b64urlDecode(sig.sig_b64url), data);
    } catch (e) {
      add("Ed25519 signature", false, "Could not verify: " + (e.message || e) + ". Your browser may not support Ed25519 yet.");
    }
    if (checks[checks.length - 1].name !== "Ed25519 signature") add("Ed25519 signature", sigOk, "key " + (sig.key_id || "?"));
    var v = body.receipt_version, prev = body.previous_body_sha256;
    add("Version fields consistent",
      Number.isInteger(v) && v >= 1 && ((v === 1 && prev === null) || (v > 1 && /^[0-9a-f]{64}$/.test(String(prev)))),
      "version " + v);
    var known = (api.KNOWN_SIGNERS && Object.keys(api.KNOWN_SIGNERS).length) ? api.KNOWN_SIGNERS : null;
    var signer = { key_id: sig.key_id || null, recognized: null, name: null };
    if (known) {
      var entry = known[sig.key_id];
      signer.recognized = !!(entry && sigOk && entry.public_key_b64url === sig.public_key_b64url);
      signer.name = signer.recognized ? entry.name : null;
      add("Signed by a recognized key", signer.recognized,
        signer.recognized ? signer.name + " (" + sig.key_id + ")" : "key " + (sig.key_id || "?") + " is not in this page's recognized-signer list");
      if (entry && signer.recognized) {
        // Revocation and validity window (gap 3). The receipt's date is the
        // timestamp token's gen_time when one is present, else the signed
        // issued_utc (claimed: the window only bounds exposure for
        // timestamped receipts).
        var revoked = entry.revoked === true;
        add("Key not revoked", !revoked, revoked ? "this key has been withdrawn" : "");
        signer.revoked = revoked;
        var dateText = (env.timestamp && env.timestamp.gen_time) || (body.issued_utc || null);
        var dateMs = dateText ? Date.parse(dateText) : NaN;
        var fromMs = entry.valid_from ? Date.parse(entry.valid_from) : NaN;
        var untilMs = entry.valid_until ? Date.parse(entry.valid_until) : NaN;
        var within = !isNaN(dateMs)
          && (isNaN(fromMs) || dateMs >= fromMs)
          && (isNaN(untilMs) || dateMs <= untilMs);
        add("Within key validity", within,
          within ? "" : "this receipt's date (" + (dateText || "?") + ") is outside the key's validity window");
        signer.withinValidity = within;
        if (!within) signer.recognized = false;
        if (revoked) signer.recognized = false;
      }
    } else {
      note("Signer not authenticated", "This page has no recognized-signer list, so it cannot confirm WHO signed this receipt. Compare key " + (sig.key_id || "?") + " with the key ID the issuer publishes.");
    }
    if (env.timestamp) {
      note("Timestamp (not checked here)",
        "The receipt carries a timestamp token dated " + env.timestamp.gen_time +
        ". This page does not check the token's signature. Run the OpenSSL command in VERIFY.md.");
    }
    if (fileBytes) {
      var fh = await sha256Hex(fileBytes);
      add("Audio file matches", fh === (body.subject || {}).file_sha256, fh);
    }
    return { ok: checks.every(function (c) { return c.ok; }), checks: checks, info: info, signer: signer, body_sha256: digest };
  }

  var api = { canonicalize: canonicalize, verifyEnvelope: verifyEnvelope, sha256Hex: sha256Hex, KNOWN_SIGNERS: KNOWN_SIGNERS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (root) root.ForgeProofVerify = api;

  // ------------------------------------------------------------------ page wiring
  if (typeof document === "undefined") return;
  var state = { env: null, file: null };
  function $(id) { return document.getElementById(id); }
  function el(tag, text, cls) {
    var n = document.createElement(tag);
    if (text != null) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }
  function readAsBuffer(file) {
    return new Promise(function (res, rej) {
      var r = new FileReader();
      r.onload = function () { res(new Uint8Array(r.result)); };
      r.onerror = function () { rej(r.error); };
      r.readAsArrayBuffer(file);
    });
  }
  function kv(list, k, v) {
    var row = el("div", null, "kv");
    row.appendChild(el("span", k, "k"));
    row.appendChild(el("span", v == null || v === "" ? "—" : v, "v"));
    list.appendChild(row);
  }
  async function run() {
    var out = $("result");
    out.textContent = "";
    if (!state.env) { out.appendChild(el("p", "Load receipt.json first.", "warn")); return; }
    var fileBytes = state.file ? await readAsBuffer(state.file) : null;
    var res;
    try {
      res = await verifyEnvelope(state.env, fileBytes);
    } catch (e) {
      out.appendChild(el("p", "Could not verify: " + (e.message || e), "bad"));
      return;
    }
    out.appendChild(el("h2", res.ok ? "Integrity checks passed" : "One or more checks failed", res.ok ? "good" : "bad"));
    var signer = res.signer || {};
    var banner;
    if (signer.revoked === true) {
      banner = el("div", "✗ Signed by a REVOKED key — this key has been withdrawn. Do not treat this receipt as issued by a trusted party.", "bad card");
    } else if (signer.withinValidity === false) {
      banner = el("div", "✗ Signed outside the key's validity window — this receipt's date falls outside the dates this key was valid for.", "bad card");
    } else if (signer.recognized === true) {
      banner = el("div", "✓ Signed by " + signer.name, "good card");
    } else if (signer.recognized === false) {
      banner = el("div", "✗ Signer NOT recognized — integrity only, authenticity NOT confirmed. Do not treat this receipt as issued by a trusted party.", "bad card");
    } else {
      banner = el("div", "ⓘ Integrity only — this page cannot confirm who signed this receipt. A valid signature here means the file and the statements have not changed, not that the issuer is who you expect.", "warn card");
    }
    out.appendChild(banner);
    var ul = el("ul");
    res.checks.forEach(function (c) {
      var li = el("li", (c.ok ? "✓ " : "✗ ") + c.name, c.ok ? "good" : "bad");
      if (c.detail) li.appendChild(el("div", c.detail, "mute"));
      ul.appendChild(li);
    });
    out.appendChild(ul);
    (res.info || []).forEach(function (n) {
      var p = el("p", "ⓘ " + n.name + ": ", "warn");
      p.appendChild(el("span", n.detail, "mute"));
      out.appendChild(p);
    });
    var b = state.env.receipt || {};
    var a = b.asserted || {};
    var o = b.observed || {};
    var st = b.status || {};
    out.appendChild(el("h2", "Status: " + (st.status || "?")));
    out.appendChild(el("p", st.meaning || "", "mute"));
    (st.reasons || []).forEach(function (r) { out.appendChild(el("p", "• " + r.text)); });
    var obs = el("div", null, "card");
    obs.appendChild(el("h3", "Observed in the file (read by ForgeProof™)"));
    kv(obs, "File SHA-256", (b.subject || {}).file_sha256);
    kv(obs, "Issued by build", ((b.tool || {}).mode) || "production");
    kv(obs, "Container text", o.container_comment);
    kv(obs, "C2PA", o.c2pa + (o.c2pa_trust ? " (" + o.c2pa_trust + ")" : ""));
    kv(obs, "Suno credential", o.suno_credential);
    kv(obs, "Acoustic marks", o.acoustic_marks);
    out.appendChild(obs);
    var asr = el("div", null, "card");
    asr.appendChild(el("h3", "Asserted by the artist (not verified by ForgeProof™)"));
    kv(asr, "Artist", a.artist);
    kv(asr, "Title", a.title);
    kv(asr, "ISRC", a.isrc);
    kv(asr, "ISWC", a.iswc);
    (a.contributors || []).forEach(function (c) { kv(asr, "Contributor", c.name + (c.role ? " · " + c.role : "") + (c.share ? " · " + c.share : "")); });
    var cs = b.cosign || {};
    kv(asr, "Co-sign", (cs.confirmed || []).length + " of " + (cs.required || 0) + " contributors confirmed");
    out.appendChild(asr);
    var lim = el("div", null, "card");
    lim.appendChild(el("h3", "What this does not prove"));
    (b.limits || []).forEach(function (l) { lim.appendChild(el("p", l, "mute")); });
    out.appendChild(lim);
  }
  document.addEventListener("DOMContentLoaded", function () {
    $("receipt").addEventListener("change", function () {
      var f = $("receipt").files[0];
      if (!f) return;
      var r = new FileReader();
      r.onload = function () {
        try { state.env = JSON.parse(r.result); $("rname").textContent = f.name; }
        catch (e) { state.env = null; $("rname").textContent = "Not valid JSON."; }
      };
      r.readAsText(f);
    });
    $("audio").addEventListener("change", function () {
      state.file = $("audio").files[0] || null;
      $("aname").textContent = state.file ? state.file.name : "";
    });
    $("go").addEventListener("click", run);
  });
})(typeof window !== "undefined" ? window : globalThis);
