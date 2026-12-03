/**
 * A small crypto inventory: the classical public-key crypto in a project's own
 * code and server config, for planning the move to post-quantum crypto.
 *
 * Four rules, each deterministic, each with its file and line:
 *
 *   crypto-rsa-short-key       medium  an RSA or DSA key under 2048 bits (weak today)
 *   crypto-weak-signature-hash medium  SHA-1 or MD5 in a signature (collisions are practical today)
 *   crypto-classical-kex       low     ECDH, X25519, DH or RSA encryption in custom code:
 *                                      data or keys it protects can be recorded now and
 *                                      decrypted once a large quantum computer exists
 *   crypto-classical-tls-groups low    a pinned TLS group list without a post-quantum hybrid
 *                                      (nginx ssl_ecdh_curve, Node ecdhCurve, Go CurvePreferences, ...)
 *
 * Severity stays low for the quantum risk ("harvest now, decrypt later" is a
 * future break) and medium only where the crypto is weak today. Nothing here
 * is high or critical, so no rule changes an exit code on its own.
 *
 * Read: JavaScript and TypeScript (comments blanked first), Go and Python for
 * key sizes and pinned TLS groups, and server config (nginx, Apache, Caddy,
 * HAProxy, OpenSSL). Tests, fixtures and dependencies are skipped. A value
 * that comes from a variable is not followed (docs/post-quantum.md, limits).
 * One finding per rule and file, with every line counted. Nothing runs.
 */
import { join, relative, resolve, sep } from "node:path";
import { readRepoFile, isRefused } from "../fs-safe.js";
import { lexJs } from "./js-lex.js";
import { walkFiles, lineIndex, CODE_FILE, COMMON_SKIP, WALK_MAX_FILES } from "./walk.js";

// JavaScript at the cap the other code scanners use (a larger file is already named by them);
// Go, Python and config up to 16 MiB, so a large generated file is read rather than refused.
export const CRYPTO_MAX_BYTES = 4 * 1024 * 1024;
export const CRYPTO_MAX_BYTES_OTHER = 16 * 1024 * 1024;
const SKIP = new Set([...COMMON_SKIP, "test", "tests", "__tests__", "fixtures", "__fixtures__", "__mocks__", "testdata", "e2e", ".venv", "venv", "site-packages", "__pycache__"]);
const TEST_FILE = /\.(?:test|spec)\.[^.]+$|_test\.go$|^test_.*\.py$|_test\.py$/;
const GO_FILE = /\.go$/;
const PY_FILE = /\.py$/;
// Server config that can pin TLS groups.
const CONF_FILE = /^(?:.+\.conf|.+\.cnf|Caddyfile|haproxy\.cfg|.+\.caddyfile|.+\.vhost)$/i;

// A post-quantum group in a list: the IANA names (RFC 10024) and OpenSSL's spellings.
const PQ_GROUP = /MLKEM|ML-KEM|KYBER/i;
const WEAK_HASH = /(?:^|[^a-z0-9])(?:sha-?1|md5|md4|md2)(?![0-9])/i;

export const RULES = {
  shortKey: "crypto-rsa-short-key",
  weakSig: "crypto-weak-signature-hash",
  kex: "crypto-classical-kex",
  tlsGroups: "crypto-classical-tls-groups",
};

/** Rule id to finding category, for the MCP tools' rule list. */
export const CRYPTO_RULES = Object.fromEntries(Object.values(RULES).map((id) => [id, "crypto"]));

const num = (s) => Number(String(s).replace(/_/g, ""));

/**
 * Hits in one file: [{ rule, line, what }]. `name` is the file name, which
 * picks the language. Exported for tests.
 */
export function cryptoSightings(text, name) {
  const hits = [];
  if (CODE_FILE.test(name)) { const { plain, code } = lexJs(text); jsSightings(plain, code, hits); }
  else if (GO_FILE.test(name)) goSightings(blankLineComments(text, "//"), hits);
  else if (PY_FILE.test(name)) pySightings(blankLineComments(text, "#"), hits);
  else if (CONF_FILE.test(name)) confSightings(blankLineComments(text, "#"), hits);
  return hits;
}

/** Blank `marker`-to-end-of-line comments (same length). Rough: a marker inside a string is cut too. */
function blankLineComments(text, marker) {
  return text.replace(new RegExp(`${marker.replace(/\//g, "\\/")}[^\\n]*`, "g"), (m) => " ".repeat(m.length));
}

function push(hits, lineAt, rule, index, what) {
  hits.push({ rule, line: lineAt(index), what });
}

function jsSightings(code, masked, hits) {
  const lineAt = lineIndex(code);
  // RSA / DSA key size: Node and WebCrypto (modulusLength), node-forge (bits), node-rsa ({ b }).
  for (const m of code.matchAll(/\bmodulusLength\s*:\s*([0-9][0-9_]{0,6})\b/g)) {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `modulusLength: ${num(m[1])}`);
  }
  for (const m of code.matchAll(/\brsa\.generateKeyPair\(\s*(?:\{\s*bits\s*:\s*)?([0-9][0-9_]{0,6})\b/g)) {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `node-forge ${num(m[1])}-bit RSA key`);
  }
  for (const m of code.matchAll(/\bnew\s+NodeRSA\(\s*\{\s*b\s*:\s*([0-9][0-9_]{0,6})\b/g)) {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `node-rsa ${num(m[1])}-bit key`);
  }
  for (const m of code.matchAll(/\bkeypair\(\s*\{\s*bits\s*:\s*([0-9][0-9_]{0,6})\b/g)) {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `keypair ${num(m[1])}-bit RSA key`);
  }

  // SHA-1 / MD5 signatures: createSign / createVerify, crypto.sign / crypto.verify with a hash name.
  for (const m of code.matchAll(/\b(create(?:Sign|Verify)|sign|verify)(?:Sync)?\(\s*(["'`])([\w-]{1,40})\2/g)) {
    if (WEAK_HASH.test(m[3])) push(hits, lineAt, RULES.weakSig, m.index, `${m[1]}("${m[3]}")`);
  }
  // WebCrypto: { name: "RSASSA-PKCS1-v1_5" | "RSA-PSS" | "ECDSA", hash: "SHA-1" } in one object.
  // Braces are paired on the string-masked text in one pass, and the signature names are looked
  // up by binary search, so many hits cost no more than one read. An object that cannot be
  // paired (no enclosing or closing brace) keeps the hit: never dropped for want of a parse.
  const sha1 = [...code.matchAll(/\bhash\s*:\s*(?:\{\s*name\s*:\s*)?(["'`])SHA-1\1/gi)].map((m) => m.index);
  if (sha1.length) {
    const sigNames = [...code.matchAll(/RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA/gi)].map((m) => m.index);
    const objects = enclosingBraces(masked, sha1);
    sha1.forEach((at, i) => {
      const [open, close] = objects[i];
      if (open === -1 || close === -1 || anyIn(sigNames, open, close)) push(hits, lineAt, RULES.weakSig, at, "WebCrypto signature with SHA-1");
    });
  }

  // Classical key exchange and public-key encryption in custom code.
  const KEX = [
    [/\bcreateECDH\(/g, "crypto.createECDH (ECDH)"],
    [/\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\(/g, "finite-field Diffie-Hellman"],
    [/\bdiffieHellman\(\s*\{/g, "crypto.diffieHellman (ECDH or X25519)"],
    [/\bpublicEncrypt\(/g, "crypto.publicEncrypt (RSA encryption)"],
    [/\bgenerateKeyPair(?:Sync)?\(\s*(["'`])(?:x25519|x448|dh)\1/g, "an X25519, X448 or DH key pair"],
    [/\bname\s*:\s*(["'`])(?:ECDH|X25519|X448|RSA-OAEP)\1/g, "WebCrypto ECDH, X25519 or RSA-OAEP"],
    [/\.getSharedSecret\(/g, "getSharedSecret (ECDH, @noble/curves or similar)"],
    [/\bnacl\.box(?:\.before|\.keyPair)?\(|\bcrypto_box_(?:seal|easy|beforenm|keypair)\w*\(|\bcrypto_kx_\w+\(/g, "NaCl or libsodium box (X25519)"],
    [/\b(?:require\(\s*|from\s+)(["'`])(?:eciesjs|eccrypto|ecies-geth|ecies-lite)\1/g, "an ECIES library (ECDH encryption)"],
  ];
  for (const [re, what] of KEX) for (const m of code.matchAll(re)) push(hits, lineAt, RULES.kex, m.index, what);

  // Pinned TLS groups in Node: ecdhCurve or tls.DEFAULT_ECDH_CURVE set to a literal list.
  for (const m of code.matchAll(/\b(ecdhCurve\s*[:=]|DEFAULT_ECDH_CURVE\s*=)\s*(["'`])([^"'`\n]{1,300})\2/g)) {
    const list = m[3].trim();
    if (!/^auto$/i.test(list) && !PQ_GROUP.test(list)) push(hits, lineAt, RULES.tlsGroups, m.index, `${m[1].startsWith("ecdhCurve") ? "ecdhCurve" : "DEFAULT_ECDH_CURVE"} "${list}"`);
  }
}

function goSightings(code, hits) {
  const lineAt = lineIndex(code);
  for (const m of code.matchAll(/\brsa\.GenerateKey\(\s*[^,()]{1,80},\s*([0-9][0-9_]{0,6})\s*\)/g)) {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `rsa.GenerateKey ${num(m[1])} bits`);
  }
  // The list runs to the next "}". Hits are in order, so the search only moves forward, and
  // the PQ group is found by binary search over its sightings: linear in the file.
  const pqAt = [...code.matchAll(new RegExp(PQ_GROUP.source, "gi"))].map((m) => m.index);
  let close = -2;
  for (const m of code.matchAll(/\bCurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{/g)) {
    const open = m.index + m[0].length - 1;
    if (close !== -1 && close < open) close = code.indexOf("}", open);
    // Unclosed: kept, never dropped.
    if (close === -1 || !anyIn(pqAt, open, close)) {
      const shown = code.slice(open + 1, close === -1 ? open + 81 : Math.min(close, open + 81)).replace(/\s+/g, " ").trim();
      push(hits, lineAt, RULES.tlsGroups, m.index, `CurvePreferences {${shown}}`);
    }
  }
  for (const m of code.matchAll(/\becdh\.(?:P256|P384|P521|X25519)\(\)\.GenerateKey\(/g)) push(hits, lineAt, RULES.kex, m.index, "crypto/ecdh key pair");
  for (const m of code.matchAll(/\brsa\.EncryptOAEP\(|\brsa\.EncryptPKCS1v15\(/g)) push(hits, lineAt, RULES.kex, m.index, "RSA encryption");
}

function pySightings(code, hits) {
  const lineAt = lineIndex(code);
  for (const m of code.matchAll(/\b(?:generate_private_key|generate_parameters)\([^()]{0,2000}?\bkey_size\s*=\s*([0-9][0-9_]{0,6})\b/g)) {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `key_size=${num(m[1])}`);
  }
  for (const m of code.matchAll(/\bRSA\.generate\(\s*([0-9][0-9_]{0,6})\b/g)) {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `RSA.generate(${num(m[1])})`);
  }
  for (const m of code.matchAll(/\bset_ecdh_curve\(\s*(["'])([^"'\n]{1,100})\1/g)) {
    if (!PQ_GROUP.test(m[2])) push(hits, lineAt, RULES.tlsGroups, m.index, `set_ecdh_curve("${m[2]}")`);
  }
  for (const m of code.matchAll(/\bec\.ECDH\(\)|\bX25519PrivateKey\.generate\(|\bdh\.generate_parameters\(/g)) push(hits, lineAt, RULES.kex, m.index, "ECDH, X25519 or DH key exchange");
}

function confSightings(conf, hits) {
  const lineAt = lineIndex(conf);
  const PINS = [
    [/\bssl_ecdh_curve\s+([^;\n]{1,300});/g, "nginx ssl_ecdh_curve"],
    [/\bSSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+([^\n]{1,300})/gi, "Apache SSLOpenSSLConfCmd"],
    [/\bssl-default-(?:bind|server)-curves\s+([^\n]{1,300})/g, "HAProxy curves"],
    [/^[ \t]*(?:bind|server)[ \t][^\n]*?[ \t]curves[ \t]+(\S{1,300})/gm, "HAProxy curves"],
    [/^[ \t]*curves[ \t]+([^\n]{1,300})/gm, "curves"],
    [/^[ \t]*(?:Groups|Curves)[ \t]*=[ \t]*([^\n]{1,300})/gm, "OpenSSL Groups"],
  ];
  for (const [re, what] of PINS) {
    for (const m of conf.matchAll(re)) {
      const list = m[1].trim();
      if (!/^auto$/i.test(list) && !PQ_GROUP.test(list)) push(hits, lineAt, RULES.tlsGroups, m.index, `${what} ${list.slice(0, 80)}`);
    }
  }
}

/**
 * For each index in `at` (ascending), [open, close] of the innermost {...} around it in
 * string-masked code, -1 where there is none. One pass with a stack.
 */
function enclosingBraces(masked, at) {
  const out = at.map(() => [-1, -1]);
  const pending = new Map(); // open index -> positions in `out` waiting for its close
  const stack = [];
  let k = 0;
  for (let i = 0; i < masked.length && (k < at.length || pending.size); i++) {
    while (k < at.length && at[k] === i) {
      const open = stack.length ? stack[stack.length - 1] : -1;
      out[k][0] = open;
      if (open !== -1) { if (!pending.has(open)) pending.set(open, []); pending.get(open).push(k); }
      k++;
    }
    const c = masked.charCodeAt(i);
    if (c === 123) stack.push(i);
    else if (c === 125 && stack.length) {
      const open = stack.pop();
      for (const j of pending.get(open) || []) out[j][1] = i;
      pending.delete(open);
    }
  }
  return out;
}

/** Is any of the sorted positions `list` inside [from, to]? Binary search. */
function anyIn(list, from, to) {
  let lo = 0, hi = list.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (list[mid] < from) lo = mid + 1; else hi = mid; }
  return lo < list.length && list[lo] <= to;
}

const TEXT = {
  [RULES.shortKey]: {
    severity: "medium",
    title: "RSA key under 2048 bits",
    description: (where) => `${where} creates an RSA or DSA key shorter than 2048 bits. Keys this short are weak today, before any quantum computer: NIST has not allowed them for new keys since 2013, and 512-bit RSA can be factored in hours on rented hardware.`,
    remediation: "Use at least 2048-bit RSA (3072 for keys that must last past 2030), or move to an elliptic-curve key. For new key exchange or encryption, plan for ML-KEM (FIPS 203), in a hybrid with X25519 where your library offers it.",
    confidence: "confirmed",
  },
  [RULES.weakSig]: {
    severity: "medium",
    title: "SHA-1 or MD5 used in a signature",
    description: (where) => `${where} signs or verifies with SHA-1 or MD5. Collisions in both are practical today (SHA-1 chosen-prefix collisions since 2020), so a forged document or certificate can carry a valid signature. This is broken now, not a quantum risk.`,
    remediation: "Sign and verify with SHA-256 or stronger (createSign(\"sha256\"), hash: \"SHA-256\"). Verifying old SHA-1 signatures for a legacy partner: limit it to that partner and plan its end.",
    confidence: "confirmed",
  },
  [RULES.kex]: {
    severity: "low",
    title: "Not quantum-ready yet: classical key exchange or encryption in your code",
    description: (where) => `${where} uses classical key exchange or public-key encryption (ECDH, X25519, DH or RSA). It is safe today. A large quantum computer could break it later, so anything it protects that is recorded now could be decrypted then ("harvest now, decrypt later"). This matters for data that must stay secret for years.`,
    remediation: "For data that must stay secret for years, plan a hybrid: keep the classical exchange and add ML-KEM-768 (FIPS 203), as TLS does with X25519MLKEM768. Node.js 24.7+ has crypto.encapsulate for ML-KEM. Better still, let TLS carry the data and drop the custom scheme. If this already runs in a hybrid with ML-KEM, mark the finding as accepted.",
    confidence: "likely",
  },
  [RULES.tlsGroups]: {
    severity: "low",
    title: "Not quantum-ready yet: TLS groups pinned without a post-quantum hybrid",
    description: (where) => `${where} pins the TLS key-exchange groups to a list with no post-quantum hybrid. Even when the TLS library supports X25519MLKEM768, this list keeps it off, so recorded traffic stays open to "harvest now, decrypt later".`,
    remediation: "Add X25519MLKEM768 first in the list (OpenSSL 3.5+, BoringSSL, Go 1.24+ as tls.X25519MLKEM768), or remove the pin and keep the library's default, which already prefers it.",
    confidence: "confirmed",
  },
};

/**
 * Findings for a repository, one per rule and file.
 * @param {string} repoPath
 * @param {{ refused?: object[], ignoredDirs?: Set<string> }} [opts] - files that could not be read go to
 *   `refused` (the scan is incomplete); `ignoredDirs` (absolute, from gitIgnored) are not entered
 */
export function scanCryptoInventory(repoPath, { refused = [], ignoredDirs = null } = {}) {
  const root = resolve(repoPath);
  const wants = (name) => !TEST_FILE.test(name) && (CODE_FILE.test(name) || GO_FILE.test(name) || PY_FILE.test(name) || CONF_FILE.test(name));
  const skipDirs = ignoredDirs ? new Set([...ignoredDirs].map((d) => resolve(d))) : null;
  const { files, truncated } = walkFiles(root, { wants, skip: SKIP, ignoredDirs: skipDirs });
  if (truncated) refused.push({ path: join(root, "(repository)"), reason: `it has more than ${WALK_MAX_FILES} files, so the crypto inventory stopped reading` });
  const findings = [];
  for (const full of files) {
    const rel = relative(root, full).split(sep).join("/");
    const name = rel.split("/").pop();
    let text;
    try {
      text = readRepoFile(full, { root, label: rel, maxBytes: CODE_FILE.test(name) ? CRYPTO_MAX_BYTES : CRYPTO_MAX_BYTES_OTHER });
    } catch (e) {
      if (isRefused(e)) { refused.push(e); continue; }
      if (e.code === "ENOENT") continue;
      refused.push({ path: full, reason: `it could not be read (${e.code || e.message})` });
      continue;
    }
    const byRule = new Map();
    for (const h of cryptoSightings(text, name)) {
      if (!byRule.has(h.rule)) byRule.set(h.rule, []);
      byRule.get(h.rule).push(h);
    }
    for (const [rule, list] of byRule) {
      list.sort((a, b) => a.line - b.line);
      const t = TEXT[rule];
      const first = list[0];
      const more = list.length > 1 ? ` (${list.length} places: lines ${list.slice(0, 8).map((h) => h.line).join(", ")}${list.length > 8 ? ", …" : ""})` : "";
      const kinds = [...new Set(list.map((h) => h.what))].slice(0, 4).join("; ");
      findings.push({
        severity: t.severity,
        title: t.title,
        description: `${t.description(`\`${rel}\` line ${first.line}${more}`)} Found: ${kinds}.`,
        remediation: t.remediation,
        url: rel,
        file: rel,
        line: first.line,
        templateId: rule,
        category: "crypto",
        source: "static-analysis",
        confidence: t.confidence,
      });
    }
  }
  return findings;
}
