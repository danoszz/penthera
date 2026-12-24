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
 * Read: JavaScript and TypeScript (comments blanked, matches inside strings ignored), Go and Python for
 * key sizes and pinned TLS groups, and server config (nginx, Apache, Caddy,
 * HAProxy, OpenSSL). Tests, fixtures and dependencies are skipped. A value
 * that comes from a variable is not followed (docs/post-quantum.md, limits).
 * One finding per rule and file, with every line counted. Nothing runs.
 */
import { lstatSync, realpathSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { readRepoFile, isRefused } from "../fs-safe.js";
import { lexJs } from "./js-lex.js";
import { oneLineBreak } from "./py-lex.js";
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
const CONF_FILE = /^(?:.+\.conf|.+\.conf\.template|.+\.cnf|Caddyfile|haproxy\.cfg|.+\.caddyfile|.+\.vhost)$/i;

// A post-quantum group in a list: the IANA names (RFC 10024) and OpenSSL's spellings.
const PQ_GROUP = /MLKEM|ML-KEM|KYBER/i;

export const RULES = {
  shortKey: "crypto-rsa-short-key",
  weakSig: "crypto-weak-signature-hash",
  kex: "crypto-classical-kex",
  tlsGroups: "crypto-classical-tls-groups",
};

/** Rule id to finding category, for the MCP tools' rule list. */
export const CRYPTO_RULES = Object.fromEntries(Object.values(RULES).map((id) => [id, "crypto"]));

const num = (s) => Number(String(s).replace(/_/g, ""));
// A full hash-algorithm name that signs with SHA-1 or MD5, as Node and OpenSSL spell them.
const WEAK_SIG_NAME = /^(?:(?:RSA|DSA|ECDSA)-)?(?:SHA-?1|MD5|MD4|MD2)(?:-2)?$|^(?:sha1|md5|md4|md2)WithRSAEncryption$|^ecdsa-with-SHA1$|^dsa_?with_?SHA1$/i;
// A token that only a TLS group list has, so `Groups = admins,staff` is not one.
const GROUP_TOKEN = /\b(?:X25519|X448|P-?256|P-?384|P-?521|prime256v1|secp\d{3}[rk]1|ffdhe\d{4}|brainpool\w+)\b/i;

/**
 * Hits in one file: [{ rule, line, what }]. `name` is the file name, which
 * picks the language. Exported for tests.
 */
export function cryptoSightings(text, name) {
  const hits = [];
  // `expr` blanks strings but keeps the code inside a template's ${...}.
  if (CODE_FILE.test(name)) { const { plain, expr } = lexJs(text); jsSightings(plain, expr, hits); }
  else if (GO_FILE.test(name)) goSightings(blankComments(text, "go"), hits);
  else if (PY_FILE.test(name)) { const t = oneLineBreak(text); pySightings(blankComments(t, "py"), blankComments(t, "py", { strings: true }), hits); }
  // After the comments are blanked: a config comment runs past a bare "\r".
  else if (CONF_FILE.test(name)) confSightings(oneLineBreak(blankComments(text, "conf")), hits);
  return hits;
}

/**
 * Comments blanked (same length, line breaks kept), strings kept whole, so a
 * `//` or `#` inside a string does not hide the rest of the line. Go: // and
 * block comments; strings "...", `...` and runes. Python: # and strings,
 * triple-quoted too. Config: # at the start of a line or after a space, and
 * strings "..." and '...' on one line.
 * One pass; the blanked text is built from slices.
 */
export function blankComments(text, lang, { strings = false } = {}) {
  const parts = [];
  const n = text.length;
  let last = 0, i = 0;
  const blank = (from, to) => { parts.push(text.slice(last, from), text.slice(from, to).replace(/[^\n]/g, " ")); last = to; };
  const lineEnd = (from) => { const e = text.indexOf("\n", from); return e === -1 ? n : e; };
  while (i < n) {
    const c = text[i];
    if (lang === "go" && c === "/" && text[i + 1] === "/") { const e = lineEnd(i); blank(i, e); i = e; continue; }
    if (lang === "go" && c === "/" && text[i + 1] === "*") { const e0 = text.indexOf("*/", i + 2); const e = e0 === -1 ? n : e0 + 2; blank(i, e); i = e; continue; }
    if (lang !== "go" && c === "#") {
      if (lang === "conf" && i > 0 && text[i - 1] !== " " && text[i - 1] !== "\t" && text[i - 1] !== "\n") { i++; continue; }
      const e = lineEnd(i); blank(i, e); i = e; continue;
    }
    if (c === '"' || c === "'" || (lang === "go" && c === "`")) {
      const close = lang === "py" && text.startsWith(c + c + c, i) ? c + c + c : c;
      const raw = c === "`";
      let j = i + close.length, end = -1;
      while (j < n) {
        if (!raw && text[j] === "\\") { j += 2; continue; }
        if (text.startsWith(close, j)) { end = j; j += close.length; break; }
        // An unterminated one-line string ends at the line, so one stray quote cannot swallow the file.
        if (!raw && close.length === 1 && text[j] === "\n") break;
        j++;
      }
      // With `strings`, the contents are blanked too (delimiters kept), for pairing brackets.
      if (strings) blank(i + close.length, Math.min(end === -1 ? j : end, n));
      i = Math.min(j, n);
      continue;
    }
    i++;
  }
  parts.push(text.slice(last));
  return parts.join("");
}

function push(hits, lineAt, rule, index, what) {
  hits.push({ rule, line: lineAt(index), what });
}

// A name called as `name(`, `name (`, `name?.(`, `name<T>(`, or as `obj["name"](`.
const callOf = (name) => new RegExp(`(?:\\b(?:${name})\\b|\\[[ \\t]*["'\`](?:${name})["'\`][ \\t]*\\])(?:[ \\t]*<[^<>()\\n]{0,80}>)?[ \\t]*(?:\\?\\.[ \\t]*)?\\(`, "g");
// A property key, bare or quoted: `modulusLength:` or `"modulusLength":`.
const keyOf = (name) => `(?:\\b${name}|["']${name}["'])[ \\t]*`;

function jsSightings(code, masked, hits) {
  const lineAt = lineIndex(code);
  // A match must start in code, not inside a string: the string-masked text keeps code (and the
  // code in a template's ${...}) as it is. The shared lexer reads an apostrophe in JSX text as a
  // string to the end of its line, so code after it on that line is not read (docs, limits).
  const inCode = (i) => masked[i] === code[i];
  const each = (re, fn) => { for (const m of code.matchAll(re)) if (inCode(m.index)) fn(m); };
  const after = (m, re) => { re.lastIndex = m.index + m[0].length; return re.exec(code); };

  // RSA / DSA key size: Node and WebCrypto (modulusLength), node-forge (bits), node-rsa ({ b }), keypair.
  each(new RegExp(`${keyOf("modulusLength")}:\\s*([0-9][0-9_]{0,6})\\b`, "g"), (m) => {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `modulusLength: ${num(m[1])}`);
  });
  each(/\brsa\.generateKeyPair\(\s*(?:\{\s*bits\s*:\s*)?([0-9][0-9_]{0,6})\b/g, (m) => {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `node-forge ${num(m[1])}-bit RSA key`);
  });
  each(/\bnew\s+NodeRSA\(\s*\{\s*b\s*:\s*([0-9][0-9_]{0,6})\b/g, (m) => {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `node-rsa ${num(m[1])}-bit key`);
  });
  each(/\bkeypair\(\s*\{\s*bits\s*:\s*([0-9][0-9_]{0,6})\b/g, (m) => {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `keypair ${num(m[1])}-bit RSA key`);
  });

  // SHA-1 / MD5 signatures: createSign / createVerify / sign / verify with a hash name as the first argument.
  const firstArg = /\s*(["'`])([\w-]{1,40})\1/y;
  each(callOf("create(?:Sign|Verify)|sign(?:Sync)?|verify(?:Sync)?"), (m) => {
    const a = after(m, firstArg);
    if (a && WEAK_SIG_NAME.test(a[2])) push(hits, lineAt, RULES.weakSig, m.index, `${m[0].replace(/[^\w]+/g, "")}("${a[2]}")`);
  });
  // WebCrypto: { name: "RSASSA-PKCS1-v1_5" | "RSA-PSS" | "ECDSA", hash: "SHA-1" } in one object.
  // Braces are paired on the string-masked text in one pass, and the signature names are looked
  // up by binary search, so many hits cost no more than one read. An object that cannot be
  // paired (no enclosing or closing brace) keeps the hit: never dropped for want of a parse.
  const sha1 = [];
  each(new RegExp(`${keyOf("hash")}:\\s*(?:\\{\\s*${keyOf("name")}:\\s*)?(["'\`])SHA-1\\1`, "gi"), (m) => sha1.push(m.index));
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
    [callOf("createECDH"), "crypto.createECDH (ECDH)"],
    [callOf("createDiffieHellman(?:Group)?|getDiffieHellman"), "finite-field Diffie-Hellman"],
    [callOf("publicEncrypt"), "crypto.publicEncrypt (RSA encryption)"],
    [callOf("getSharedSecret"), "getSharedSecret (ECDH, @noble/curves or similar)"],
    [/\bnacl\.box(?:\.before|\.keyPair)?\(|\bcrypto_box_(?:seal|easy|beforenm|keypair)\w*\(|\bcrypto_kx_\w+\(/g, "NaCl or libsodium box (X25519)"],
    [/\b(?:require\(\s*|from\s+)(["'`])(?:eciesjs|eccrypto|ecies-geth|ecies-lite)\1/g, "an ECIES library (ECDH encryption)"],
    [new RegExp(`${keyOf("name")}:\\s*(["'\`])(?:ECDH|X25519|X448|RSA-OAEP)\\1`, "g"), "WebCrypto ECDH, X25519 or RSA-OAEP"],
  ];
  for (const [re, what] of KEX) each(re, (m) => push(hits, lineAt, RULES.kex, m.index, what));
  each(callOf("diffieHellman"), (m) => { if (after(m, /\s*\{/y)) push(hits, lineAt, RULES.kex, m.index, "crypto.diffieHellman (ECDH or X25519)"); });
  each(callOf("generateKeyPair(?:Sync)?"), (m) => {
    const a = after(m, firstArg);
    if (a && /^(?:x25519|x448|dh)$/i.test(a[2])) push(hits, lineAt, RULES.kex, m.index, "an X25519, X448 or DH key pair");
  });

  // Pinned TLS groups in Node: ecdhCurve or tls.DEFAULT_ECDH_CURVE set to a literal list.
  const pinned = (m, what, list) => {
    if (!/^auto$/i.test(list) && !PQ_GROUP.test(list)) push(hits, lineAt, RULES.tlsGroups, m.index, `${what} "${list}"`);
  };
  each(new RegExp(`${keyOf("ecdhCurve")}[:=]\\s*(["'\`])([^"'\`\\n]{1,300})\\1`, "g"), (m) => pinned(m, "ecdhCurve", m[2].trim()));
  each(/\bDEFAULT_ECDH_CURVE\s*=\s*(["'`])([^"'`\n]{1,300})\1/g, (m) => pinned(m, "tls.DEFAULT_ECDH_CURVE", m[2].trim()));
}

function goSightings(code, hits) {
  const lineAt = lineIndex(code);
  for (const m of code.matchAll(/\brsa\.GenerateKey\(\s*[^,()\s][^,()]{0,79},\s*([0-9][0-9_]{0,6})[ \t\r\n]*(?:,[ \t\r\n]*)?\)/g)) {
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
      const shown = code.slice(open + 1, close === -1 ? open + 81 : Math.min(close, open + 81)).split(/\s/).filter(Boolean).join(" ");
      push(hits, lineAt, RULES.tlsGroups, m.index, `CurvePreferences {${shown}}`);
    }
  }
  for (const m of code.matchAll(/\becdh\.(?:P256|P384|P521|X25519)\(\)\.GenerateKey\(/g)) push(hits, lineAt, RULES.kex, m.index, "crypto/ecdh key pair");
  for (const m of code.matchAll(/\brsa\.EncryptOAEP\(|\brsa\.EncryptPKCS1v15\(/g)) push(hits, lineAt, RULES.kex, m.index, "RSA encryption");
}

function pySightings(code, masked, hits) {
  const lineAt = lineIndex(code);
  // key_size=N inside the call's own parentheses (paired in one pass over the string-masked
  // text, so a ")" in a string does not end the call), or N as the second argument.
  // Positions only (the "(" of each call), so a file of many calls holds numbers, not match objects.
  const opens = [];
  for (const m of code.matchAll(/\b(?:generate_private_key|generate_parameters)\(/g)) opens.push(m.index + m[0].length - 1);
  if (opens.length) {
    const closes = closingParens(masked, opens);
    const sizeAt = [], sizeOf = [];
    for (const m of code.matchAll(/\bkey_size\s*=\s*([0-9][0-9_]{0,6})\b/g)) { sizeAt.push(m.index); sizeOf.push(num(m[1])); }
    opens.forEach((open, ci) => {
      const close = closes[ci];
      // Unclosed: the first key_size after the call is read.
      const k = firstAtOrAfter(sizeAt, open);
      if (k < sizeAt.length && (close === -1 || sizeAt[k] < close) && sizeOf[k] < 2048) {
        push(hits, lineAt, RULES.shortKey, open, `key_size=${sizeOf[k]}`);
      }
    });
  }
  for (const m of code.matchAll(/\b(?:generate_private_key|generate_parameters)\(\s*[^,()=\s][^,()=]{0,39}(?:\([^()]{0,20}\))?\s*,\s*([0-9][0-9_]{0,6})\s*[,)]/g)) {
    if (num(m[1]) < 2048) push(hits, lineAt, RULES.shortKey, m.index, `${num(m[1])}-bit key`);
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
  // Each value starts with a non-space, so the spaces before it and the value never compete.
  const PINS = [
    // nginx lets line breaks, and comments (blanked here), stand before the ";".
    [/\bssl_ecdh_curve[ \t]+([^;\s][^;\n]{0,299})(?:\n[ \t\r\n]{0,299})?;/g, "nginx ssl_ecdh_curve"],
    [/\bSSLOpenSSLConfCmd[ \t]+(?:Curves|Groups)[ \t]+(\S[^\n]{0,299})/gi, "Apache SSLOpenSSLConfCmd"],
    [/\bssl-default-(?:bind|server)-curves[ \t]+(\S{1,300})/g, "HAProxy curves"],
    [/^[ \t]*(?:bind|server)[ \t][^\n]*?[ \t]curves[ \t]+(\S{1,300})/gm, "HAProxy curves"],
    [/^[ \t]*curves[ \t]+(\S[^\n]{0,299})/gm, "curves"],
    [/^[ \t]*(?:Groups|Curves)[ \t]*=[ \t]*(\S[^\n]{0,299})/gmi, "OpenSSL Groups"],
  ];
  for (const [re, what] of PINS) {
    for (const m of conf.matchAll(re)) {
      const list = m[1].trim();
      if (!/^auto$/i.test(list) && !PQ_GROUP.test(list) && GROUP_TOKEN.test(list)) push(hits, lineAt, RULES.tlsGroups, m.index, `${what} ${list.slice(0, 80)}`);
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

/**
 * For each "(" at the sorted positions `opens`, the index of its ")", or -1. One pass with a
 * depth counter; memory grows with the number of calls, not with the file.
 */
function closingParens(text, opens) {
  const out = opens.map(() => -1);
  const pending = new Map(); // depth -> calls opened at that depth
  let depth = 0, k = 0;
  for (let i = 0; i < text.length && (k < opens.length || pending.size); i++) {
    const c = text.charCodeAt(i);
    if (c === 40) {
      if (k < opens.length && opens[k] === i) {
        if (!pending.has(depth)) pending.set(depth, []);
        pending.get(depth).push(k++);
      }
      depth++;
    } else if (c === 41 && depth > 0) {
      depth--;
      for (const j of pending.get(depth) || []) out[j] = i;
      pending.delete(depth);
    }
  }
  return out;
}

/** Index of the first sorted position at or after `from` (list.length when none). */
function firstAtOrAfter(list, from) {
  let lo = 0, hi = list.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (list[mid] < from) lo = mid + 1; else hi = mid; }
  return lo;
}

/** Is any of the sorted positions `list` inside [from, to]? Binary search. */
function anyIn(list, from, to) {
  const lo = firstAtOrAfter(list, from);
  return lo < list.length && list[lo] <= to;
}

const TEXT = {
  [RULES.shortKey]: {
    severity: "medium",
    title: "RSA key under 2048 bits",
    description: (where) => `${where} creates an RSA or DSA key shorter than 2048 bits. Keys this short are weak today, before any quantum computer.`,
    remediation: "Use at least 2048-bit RSA, or move to an elliptic-curve key. For new key exchange or encryption, plan for ML-KEM (FIPS 203), in a hybrid with X25519 where your library offers it.",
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
  const seen = new Set();
  // Regular files before links, so a finding names the file rather than a link to it.
  const isLink = (f) => { try { return lstatSync(f).isSymbolicLink(); } catch { return false; } };
  const ordered = [...files.filter((f) => !isLink(f)), ...files.filter(isLink)];
  for (const full of ordered) {
    const rel = relative(root, full).split(sep).join("/");
    // An in-repo link to a file already read (sites-enabled -> sites-available) is one file.
    let real = full;
    try { real = realpathSync(full); } catch { /* the read below names it */ }
    if (seen.has(real)) continue;
    seen.add(real);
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
      const lines = [...new Set(list.map((h) => h.line))];
      const t = TEXT[rule];
      const first = list[0];
      const more = lines.length > 1 ? ` (${lines.length} places: lines ${lines.slice(0, 8).join(", ")}${lines.length > 8 ? ", …" : ""})` : "";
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
