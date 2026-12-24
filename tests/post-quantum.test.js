/**
 * Post-quantum readiness: the TLS key-exchange group (lib/tls-pq.js, the CLI's
 * checkTls and the live check's guard and grade) and the repo crypto inventory
 * (lib/whitebox/crypto-inventory.js). Offline: every server is local, on port 0,
 * configured with one group at a time.
 */
import { describe, it, expect, afterAll } from "vitest";
import tls from "node:tls";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { selfSignedCert, issueCert } from "./fixtures/tls/cert.js";
import { cpuMs } from "./fixtures/cpu-time.js";
import {
  keyExchangeVerdict, keyExchangeFinding, pqGroupList, pqConnectOptions, runtimePqGroups, readKeyExchange, BROWSER_GROUPS, PQ_HYBRID_GROUP,
} from "../lib/tls-pq.js";
import { checkTls } from "../lib/tls.js";
import { tlsInfo, fetchBody, parseTarget } from "../api/_lib/guard.mjs";
import { grade } from "../api/_lib/grade.mjs";
import { cryptoSightings, scanCryptoInventory, RULES } from "../lib/whitebox/crypto-inventory.js";
import { plainWords } from "../src/report/plain.js";

const PQ = runtimePqGroups();
const NO_PQ = `this runtime (OpenSSL ${process.versions.openssl}) has no ML-KEM`;

describe("reading the key-exchange group", () => {
  const v = (protocol, keyInfo, offeredPq = true) => keyExchangeVerdict({ protocol, keyInfo, offeredPq });

  it("reads Node's empty key info under TLS 1.3 as the hybrid, only when the hybrid was offered", () => {
    expect(v("TLSv1.3", {})).toMatchObject({ status: "hybrid", group: PQ_HYBRID_GROUP });
    expect(v("TLSv1.3", {}, false).status).toBe("not-checked");
    // Node 26's shape for a KEM group: every field present and undefined.
    expect(v("TLSv1.3", { type: undefined, name: undefined, size: undefined }).status).toBe("hybrid");
    expect(v("TLSv1.3", { type: undefined, name: undefined, size: 253 }).status).toBe("not-checked");
  });

  it("reads a named ML-KEM group by its name", () => {
    expect(v("TLSv1.3", { type: "KEM", name: "SecP256r1MLKEM768" })).toMatchObject({ status: "hybrid", group: "SecP256r1MLKEM768" });
    expect(v("TLSv1.3", { name: "X25519MLKEM768" }, false).status).toBe("not-checked");
  });

  it("calls a classical group classical only when the hybrid was on offer", () => {
    expect(v("TLSv1.3", { type: "ECDH", name: "X25519", size: 253 })).toMatchObject({ status: "classical", group: "X25519" });
    expect(v("TLSv1.3", { type: "DH", size: 2048 })).toMatchObject({ status: "classical", group: "DH 2048" });
    // A runtime that cannot offer the hybrid learns nothing from a classical answer.
    const n = v("TLSv1.3", { type: "ECDH", name: "X25519", size: 253 }, false);
    expect(n.status).toBe("not-checked");
    expect(n.reason).toMatch(/cannot offer post-quantum key exchange/);
  });

  it("calls TLS 1.2 and older classical, whatever the runtime can offer", () => {
    for (const p of ["TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3"]) {
      expect(v(p, { type: "ECDH", name: "X25519" }, false).status, p).toBe("classical");
    }
    expect(v("TLSv1.2", {}, false).reason).toMatch(/needs TLS 1\.3/);
    // A client held to TLS 1.2 (node --tls-max-v1.2) learns nothing from a TLS 1.2 answer.
    expect(keyExchangeVerdict({ protocol: "TLSv1.2", keyInfo: { type: "ECDH", name: "X25519" }, offeredPq: true, offeredTls13: false }).status).toBe("not-checked");
  });

  it("says not checked, never ready or not ready, when it cannot tell", () => {
    expect(v(null, {}).status).toBe("not-checked");
    expect(v("TLSv1.3", undefined).status).toBe("not-checked"); // no getEphemeralKeyInfo
    expect(v("TLSv1.3", null).status).toBe("not-checked");
    expect(v("TLSv1.3", { type: "SOMETHING", name: "Z" }).status).toBe("not-checked");
    expect(v("TLSv1.3", { type: "ECDH" }).status).toBe("not-checked"); // no name to report
    expect(v("TLSv1.4", {}).status).toBe("not-checked");
    expect(readKeyExchange({}, true).status).toBe("not-checked"); // a socket with neither call
    expect(readKeyExchange({ getProtocol: () => "TLSv1.3", getEphemeralKeyInfo: () => { throw new Error("x"); } }, true).status).toBe("not-checked");
  });

  it("makes a low note for classical only, with the fix in plain words", () => {
    expect(keyExchangeFinding(v("TLSv1.3", {}))).toBeNull();
    expect(keyExchangeFinding({ status: "not-checked", reason: "x" })).toBeNull();
    const f = keyExchangeFinding(v("TLSv1.3", { type: "ECDH", name: "X25519" }));
    expect(f).toMatchObject({ severity: "low", title: "Not quantum-ready yet: TLS key exchange is classical", templateId: "tls-pq-key-exchange" });
    expect(f.remediation).toMatch(/Vercel, Cloudflare/);
    expect(f.remediation).toMatch(/OpenSSL 3\.5/);
    expect(`${f.title} ${f.description} ${f.remediation}`).not.toMatch(/quantum-safe|quantum-proof/i);
    expect(plainWords(f)?.act).toMatch(/X25519MLKEM768/);
  });

  it("degrades to the default handshake when the runtime has no ML-KEM", () => {
    const refuse = () => { throw new Error("Failed to set ECDH curve"); };
    expect(pqGroupList(refuse)).toBeNull();
    expect(pqConnectOptions(null)).toEqual({});
    // Only the plain list is understood: use it.
    const only = (ok) => ({ ecdhCurve }) => { if (ecdhCurve !== ok) throw new Error("Failed to set ECDH curve"); };
    expect(pqGroupList(only(BROWSER_GROUPS.replace(/\*/g, "")))).toBe(BROWSER_GROUPS.replace(/\*/g, ""));
    // A runtime that accepts any name at all cannot be trusted to have offered the hybrid.
    expect(pqGroupList(() => {})).toBeNull();
  });

  it("matches what this runtime can do (Node 22.20+, 24.5+, 26 have OpenSSL 3.5)", () => {
    const [major, minor] = process.versions.openssl.split(".").map(Number);
    expect(Boolean(PQ)).toBe(major > 3 || (major === 3 && minor >= 5));
  });
});

// One server per group, the way a site's TLS terminator would be set up.
const servers = [];
afterAll(() => Promise.all(servers.map((s) => new Promise((r) => s.close(r)))));
const serve = (opts) => new Promise((resolve) => {
  const s = tls.createServer({ ...selfSignedCert({ cn: "pq.test", crv: "P-256" }), ...opts }, (sock) => sock.end());
  servers.push(s);
  s.listen(0, "127.0.0.1", () => resolve(s.address().port));
});

describe.skipIf(!PQ)(`checkTls reads the group from its one handshake${PQ ? "" : ` (skipped: ${NO_PQ})`}`, () => {
  const cases = [
    ["X25519MLKEM768", "hybrid", "X25519MLKEM768"],
    ["X25519", "classical", "X25519"],
    ["P-256", "classical", "prime256v1"],
    ["P-384", "classical", "secp384r1"],
    ["X448", "classical", "X448"],
    ["ffdhe2048", "classical", "DH 2048"],
    // A server that has the hybrid but prefers X25519 picks X25519: classical, as a browser would see.
    ["X25519:X25519MLKEM768", "classical", "X25519"],
    ["X25519MLKEM768:X25519", "hybrid", "X25519MLKEM768"],
  ];
  for (const [groups, status, group] of cases) {
    it(`a server with ${groups} reads as ${status}`, async () => {
      const port = await serve({ ecdhCurve: groups });
      const r = await checkTls("localhost", port);
      expect(r.protocol).toBe("TLSv1.3");
      expect(r.keyExchange).toMatchObject({ status, group });
      const notes = r.findings.filter((f) => f.templateId === "tls-pq-key-exchange");
      expect(notes).toHaveLength(status === "classical" ? 1 : 0);
      if (notes.length) expect(notes[0].severity).toBe("low");
    });
  }

  it("a TLS 1.2-only server reads as classical", async () => {
    const port = await serve({ maxVersion: "TLSv1.2" });
    const r = await checkTls("localhost", port);
    expect(r.protocol).toBe("TLSv1.2");
    expect(r.keyExchange.status).toBe("classical");
    expect(r.findings.some((f) => f.templateId === "tls-pq-key-exchange")).toBe(true);
  });

  it("still completes with a server that has only P-521, so the TLS check reaches what it reached before", async () => {
    const port = await serve({ ecdhCurve: "P-521" });
    const r = await checkTls("localhost", port);
    expect(r.error).toBeUndefined();
    expect(r.keyExchange).toMatchObject({ status: "classical", group: "secp521r1" });
  });
});

describe.skipIf(!PQ)(`the live check offers the hybrid and reads it${PQ ? "" : ` (skipped: ${NO_PQ})`}`, () => {
  // The test client trusts its own CA, so the handshake is validated as usual.
  const ca = issueCert({ cn: "PQ Test CA", ca: true });
  const leaf = issueCert({ san: ["localhost"], issuer: ca.signer, days: [-1, 90] });
  const connect = (port, opts) => new Promise((resolve, reject) => {
    const c = tls.connect({ host: "127.0.0.1", servername: "localhost", port, ca: ca.cert, ...opts }, () => { resolve(c); });
    c.on("error", reject);
  });

  it("tlsInfo names the group of a real socket", async () => {
    const hybrid = await connect(await serve({ key: leaf.key, cert: leaf.cert, ecdhCurve: "X25519MLKEM768" }), pqConnectOptions());
    expect(hybrid.authorized).toBe(true);
    expect(tlsInfo(hybrid, true).keyExchange).toMatchObject({ status: "hybrid", group: "X25519MLKEM768" });
    hybrid.end();
    const classic = await connect(await serve({ key: leaf.key, cert: leaf.cert, ecdhCurve: "X25519" }), pqConnectOptions());
    expect(tlsInfo(classic, true).keyExchange).toMatchObject({ status: "classical", group: "X25519" });
    classic.end();
  });

  it("the guard's request offers the hybrid: a hybrid-only server gets as far as the certificate", async () => {
    // Without the hybrid in the offer the handshake fails (unreachable); with it, the
    // self-signed certificate is what stops the request (tls_invalid).
    const port = await serve({ ecdhCurve: "X25519MLKEM768" });
    const target = parseTarget(`https://pq.example.org:${port}/`, { anyPort: true });
    const err = await fetchBody(target, { lookup: async () => [{ address: "127.0.0.1", family: 4 }], allowPrivate: true, anyPort: true, timeout: 2000 }).catch((e) => e);
    expect(err.code).toBe("tls_invalid");
  });
});

describe("the live check's grade", () => {
  const base = {
    url: "https://example.org/", status: 200, hops: [{ url: "https://example.org/", status: 200 }],
    headers: { "strict-transport-security": "max-age=63072000" },
  };
  const tlsOf = (keyExchange) => ({ protocol: "TLSv1.3", validTo: "Dec 31 23:59:59 2030 GMT", issuer: "Let's Encrypt", keyExchange });
  const kx = (status, group) => ({ status, group, protocol: "TLSv1.3", reason: "the server chose it." });

  it("passes a hybrid, notes a classical group as low, and leaves the score alone", () => {
    const none = grade({ ...base, tls: tlsOf(undefined) });
    const hybrid = grade({ ...base, tls: tlsOf(kx("hybrid", "X25519MLKEM768")) });
    const classic = grade({ ...base, tls: tlsOf(kx("classical", "X25519")) });
    expect(none.checks.find((c) => c.id === "pq")).toBeUndefined();
    expect(hybrid.checks.find((c) => c.id === "pq")).toMatchObject({ passed: true, weight: 0, title: "Post-quantum key exchange (X25519MLKEM768)" });
    const note = classic.checks.find((c) => c.id === "pq");
    expect(note).toMatchObject({ passed: false, weight: 0, severity: "low", title: "Not quantum-ready yet: classical key exchange" });
    expect(note.fix).toMatch(/Vercel, Cloudflare/);
    expect(hybrid.score).toBe(none.score);
    expect(classic.score).toBe(none.score);
  });

  it("shows nothing when the runtime could not tell: not checked is not a fail", () => {
    const r = grade({ ...base, tls: tlsOf(kx("not-checked", null)) });
    expect(r.checks.find((c) => c.id === "pq")).toBeUndefined();
  });
});

describe("the crypto inventory", () => {
  const rules = (text, name) => cryptoSightings(text, name).map((h) => h.rule);

  it("flags RSA keys under 2048 bits and leaves 2048 and up alone", () => {
    expect(rules(`generateKeyPairSync("rsa", { modulusLength: 1024 })`, "a.js")).toEqual([RULES.shortKey]);
    expect(rules(`generateKeyPairSync("rsa", { modulusLength: 1_024 })`, "a.js")).toEqual([RULES.shortKey]);
    expect(rules(`generateKeyPairSync("rsa", { modulusLength: 2048 })`, "a.js")).toEqual([]);
    expect(rules(`generateKeyPairSync("rsa", { publicExponent: 65537, ${" ".repeat(5000)} modulusLength: 512 })`, "a.js")).toEqual([RULES.shortKey]);
    expect(rules(`forge.pki.rsa.generateKeyPair({ bits: 1024, e: 0x10001 })`, "a.js")).toEqual([RULES.shortKey]);
    expect(rules(`new NodeRSA({ b: 512 })`, "a.js")).toEqual([RULES.shortKey]);
    expect(rules(`k, _ := rsa.GenerateKey(rand.Reader, 1024)`, "a.go")).toEqual([RULES.shortKey]);
    expect(rules(`rsa.generate_private_key(public_exponent=65537,\n    key_size=1024)`, "a.py")).toEqual([RULES.shortKey]);
    expect(rules(`lru_cache(key_size=16)`, "a.py")).toEqual([]);
  });

  it("reads the call shapes people write, and ignores the words inside strings", () => {
    for (const code of [
      `crypto["createECDH"]("prime256v1")`,
      `crypto.createECDH ("prime256v1")`,
      `crypto.createECDH?.("prime256v1")`,
      `crypto.publicEncrypt (pub, buf)`,
      `const { createECDH } = require("crypto"); createECDH("p")`,
    ]) expect(rules(code, "a.ts"), code).toContain(RULES.kex);
    expect(rules(`crypto["createSign"]("sha1")`, "a.ts")).toEqual([RULES.weakSig]);
    expect(rules(`const o = {"modulusLength": 1024}`, "a.ts")).toEqual([RULES.shortKey]);
    expect(rules(`tls.createServer({"ecdhCurve": "X25519"})`, "a.ts")).toEqual([RULES.tlsGroups]);
    expect(rules(`throw new Error("createECDH( failed")`, "a.ts")).toEqual([]);
    expect(rules(`const msg = "modulusLength: 1024 is too short"`, "a.ts")).toEqual([]);
    expect(rules(`x.verify('sha1-token')`, "a.ts")).toEqual([]);
    // Code inside a template's \${...} is code.
    expect(rules("log(`sig: ${crypto.createSign('sha1').sign(k, 'hex')}`)", "a.ts")).toEqual([RULES.weakSig]);
    expect(rules("const s = `${crypto.createECDH('p')}`", "a.ts")).toEqual([RULES.kex]);
  });

  it("keeps strings whole when it blanks Go and Python comments", () => {
    expect(rules(`u := "https://x"; k, _ := rsa.GenerateKey(r, 1024)`, "a.go")).toEqual([RULES.shortKey]);
    expect(rules("k, _ := rsa.GenerateKey(\n\trand.Reader,\n\t1024,\n)", "a.go")).toEqual([RULES.shortKey]);
    expect(rules(`// rsa.GenerateKey(r, 1024)\n/* rsa.GenerateKey(r, 512) */`, "a.go")).toEqual([]);
    expect(rules(`c = "#fff"; k = rsa.generate_private_key(public_exponent=65537, key_size=1024)`, "a.py")).toEqual([RULES.shortKey]);
    expect(rules(`k = rsa.generate_private_key(65537, 1024)`, "a.py")).toEqual([RULES.shortKey]);
    expect(rules(`k = rsa.generate_private_key(public_exponent=int(65537), key_size=1024)`, "a.py")).toEqual([RULES.shortKey]);
    expect(rules(`k = rsa.generate_private_key(public_exponent=65537, key_size=4096)\ncache(key_size=16)`, "a.py")).toEqual([]);
    expect(rules(`# k = rsa.generate_private_key(65537, 1024)\ns = """\n# not a comment\n"""`, "a.py")).toEqual([]);
    expect(rules(`k = rsa.generate_private_key(public_exponent=65537, backend=b(")"), key_size=1024)`, "a.py")).toEqual([RULES.shortKey]);
  });

  it("flags SHA-1 and MD5 in signatures, not in HMAC or plain hashes", () => {
    expect(rules(`crypto.createSign("RSA-SHA1")`, "a.ts")).toEqual([RULES.weakSig]);
    expect(rules(`createVerify('sha1')`, "a.ts")).toEqual([RULES.weakSig]);
    expect(rules(`crypto.sign("md5", data, key)`, "a.ts")).toEqual([RULES.weakSig]);
    expect(rules(`crypto.createSign("sha256")`, "a.ts")).toEqual([]);
    expect(rules(`crypto.createHash("md5")`, "a.ts")).toEqual([]);
    expect(rules(`crypto.createHmac("sha1", secret)`, "a.ts")).toEqual([]);
    expect(rules(`object.assign("sha1")`, "a.ts")).toEqual([]);
    expect(rules(`subtle.importKey("spki", k, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" }, false, ["verify"])`, "a.ts")).toEqual([RULES.weakSig]);
    expect(rules(`subtle.importKey("raw", k, { name: "ECDSA", namedCurve: "P-256", hash: { name: "SHA-1" } }, false, ["verify"])`, "a.ts")).toEqual([RULES.weakSig]);
    expect(rules(`subtle.importKey("raw", k, { name: "HMAC", hash: "SHA-1" }, false, ["sign"])`, "a.ts")).toEqual([]);
    expect(rules(`subtle.importKey("raw", k, { name: "RSA-OAEP", hash: "SHA-1" }, false, ["encrypt"])`, "a.ts")).toEqual([RULES.kex]);
    // A brace inside a string does not move the object.
    expect(rules(`const o = { name: "RSA-PSS", note: "}", hash: "SHA-1" }`, "a.ts")).toEqual([RULES.weakSig]);
    // Padding inside the object does not hide it.
    expect(rules(`const o = { name: "RSA-PSS", ${"x: 1, ".repeat(2000)} hash: "SHA-1" }`, "a.ts")).toEqual([RULES.weakSig]);
    // No object around it: kept, never dropped.
    expect(rules(`hash: "SHA-1"`, "a.ts")).toEqual([RULES.weakSig]);
  });

  it("notes classical key exchange and RSA encryption in custom code", () => {
    for (const code of [
      `const e = crypto.createECDH("prime256v1")`,
      `const dh = createDiffieHellman(2048)`,
      `crypto.diffieHellman({ privateKey, publicKey })`,
      `crypto.publicEncrypt(pub, buf)`,
      `generateKeyPairSync("x25519")`,
      `subtle.deriveBits({ name: "ECDH", public: k }, priv, 256)`,
      `x25519.getSharedSecret(a, b)`,
      `nacl.box(msg, nonce, pk, sk)`,
      `import { encrypt } from "eciesjs"`,
    ]) expect(rules(code, "a.js"), code).toEqual([RULES.kex]);
    expect(rules(`const k = ecdh.X25519().GenerateKey(rand.Reader)`, "a.go")).toEqual([RULES.kex]);
    expect(rules(`shared = ec.ECDH()`, "a.py")).toEqual([RULES.kex]);
    // Comments are not code.
    expect(rules(`// crypto.createECDH("prime256v1")\n/* publicEncrypt(k, b) */`, "a.js")).toEqual([]);
    // Signatures alone are not key exchange.
    expect(rules(`generateKeyPairSync("ed25519")`, "a.js")).toEqual([]);
  });

  it("flags pinned TLS groups without a hybrid, and passes lists that have one", () => {
    expect(rules(`tls.createServer({ ecdhCurve: "X25519:P-256" })`, "a.js")).toEqual([RULES.tlsGroups]);
    expect(rules(`tls.DEFAULT_ECDH_CURVE = "prime256v1"`, "a.js")).toEqual([RULES.tlsGroups]);
    expect(rules(`tls.createServer({ ecdhCurve: "X25519MLKEM768:X25519" })`, "a.js")).toEqual([]);
    expect(rules(`tls.createServer({ ecdhCurve: "auto" })`, "a.js")).toEqual([]);
    expect(rules(`ssl_ecdh_curve X25519:prime256v1;`, "nginx.conf")).toEqual([RULES.tlsGroups]);
    expect(rules(`ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`, "site.conf")).toEqual([]);
    expect(rules(`# ssl_ecdh_curve prime256v1;`, "nginx.conf")).toEqual([]);
    expect(rules(`SSLOpenSSLConfCmd Curves X25519:secp256r1`, "ssl.conf")).toEqual([RULES.tlsGroups]);
    expect(rules(`  bind :443 ssl crt /etc/x.pem curves X25519:P-256`, "haproxy.cfg")).toEqual([RULES.tlsGroups]);
    expect(rules(`ssl-default-bind-curves X25519:P-256`, "haproxy.cfg")).toEqual([RULES.tlsGroups]);
    expect(rules(`tls {\n  curves x25519 secp256r1\n}`, "Caddyfile")).toEqual([RULES.tlsGroups]);
    expect(rules(`[system_default_sect]\nGroups = X25519:P-256`, "openssl.cnf")).toEqual([RULES.tlsGroups]);
    expect(rules(`groups = x25519:secp256r1`, "openssl.cnf")).toEqual([RULES.tlsGroups]);
    expect(rules(`Groups = admins,staff`, "app.conf")).toEqual([]);
    expect(rules(`ssl_ecdh_curve X25519:prime256v1;`, "default.conf.template")).toEqual([RULES.tlsGroups]);
    expect(rules(`add_header X-Color "#fff"; ssl_ecdh_curve prime256v1;`, "nginx.conf")).toEqual([RULES.tlsGroups]);
    expect(rules(`set $x "a #"; ssl_ecdh_curve X25519:prime256v1;`, "nginx.conf")).toEqual([RULES.tlsGroups]);
    expect(rules(`c := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}`, "a.go")).toEqual([RULES.tlsGroups]);
    expect(rules(`c := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}`, "a.go")).toEqual([]);
    // Unclosed list: kept.
    expect(rules(`c := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519`, "a.go")).toEqual([RULES.tlsGroups]);
    expect(rules(`ctx.set_ecdh_curve("prime256v1")`, "a.py")).toEqual([RULES.tlsGroups]);
  });

  it("finds a hit on the last line with no newline, and in CRLF files", () => {
    expect(rules(`a();\r\nb();\r\nconst e = crypto.createECDH("prime256v1")`, "a.js")).toEqual([RULES.kex]);
    expect(cryptoSightings(`a\r\nb\r\nssl_ecdh_curve prime256v1;`, "x.conf")[0].line).toBe(3);
    expect(rules("", "a.js")).toEqual([]);
  });

  it("reads an nginx value whose semicolon is on the next line, after any line breaks", () => {
    for (const nl of ["\n", "\r\n", "\r", "\n    ", " \r\n\t", "\n\n", "\r\n\r\n", "\r\r", "\r \r", "\r" + " ".repeat(150), "\n# note\n"]) {
      expect(rules(`ssl_ecdh_curve secp384r1${nl};`, "nginx.conf"), JSON.stringify(nl)).toEqual([RULES.tlsGroups]);
      expect(rules(`ssl_ecdh_curve X25519MLKEM768:X25519${nl};`, "nginx.conf"), JSON.stringify(nl)).toEqual([]);
    }
    // The next directive is not part of the value.
    expect(rules("ssl_ecdh_curve secp384r1\nssl_protocols TLSv1.3;", "nginx.conf")).toEqual([]);
  });

  it("stays linear on many hits (WebCrypto objects, Go lists)", () => {
    const time = (text, name) => cpuMs(() => cryptoSightings(text, name), { runs: 2 });
    const js = (n) => `{ name: "HMAC", hash: "SHA-1" }, `.repeat(n);
    const go = (n) => "CurvePreferences: []tls.CurveID{ ".repeat(n);
    // The value regexes start with a non-space, so long runs of spaces cost one pass.
    const nginx = (n) => `ssl_ecdh_curve${" ".repeat(1000)}`.repeat(Math.ceil(n / 50));
    const nginxBreaks = (n) => `ssl_ecdh_curve ${"x".repeat(290)}\n${" ".repeat(700)}`.repeat(Math.ceil(n / 50));
    const goKey = (n) => `rsa.GenerateKey(${" ".repeat(1000)}`.repeat(Math.ceil(n / 50));
    const py = (n) => "rsa.generate_private_key(".repeat(Math.ceil(n / 2)) + "(".repeat(n);
    for (const [make, name] of [[js, "a.ts"], [go, "a.go"], [nginx, "nginx.conf"], [nginxBreaks, "nginx.conf"], [goKey, "a.go"], [py, "a.py"]]) {
      time(make(2000), name);
      const small = Math.max(1, time(make(20_000), name));
      const big = time(make(160_000), name);
      expect(big, name).toBeLessThan(small * 8 * 4 + 200);
    }
  });

  describe("on a repository", () => {
    const root = mkdtempSync(join(tmpdir(), "penthera-pq-"));
    afterAll(() => rmSync(root, { recursive: true, force: true }));
    const put = (rel, text) => { mkdirSync(join(root, rel, ".."), { recursive: true }); writeFileSync(join(root, rel), text); };
    put("src/keys.ts", `import crypto from "node:crypto";\nexport const k = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });\nexport const e = crypto.createECDH("prime256v1");\nexport const f = crypto.createECDH("secp384r1");\n`);
    put("deploy/nginx.conf", "server {\n  ssl_ecdh_curve X25519:prime256v1;\n}\n");
    put("tests/keys.test.ts", `crypto.generateKeyPairSync("rsa", { modulusLength: 512 });`);
    put("src/keys.test.ts", `crypto.generateKeyPairSync("rsa", { modulusLength: 512 });`);
    put("node_modules/x/index.js", `crypto.createECDH("prime256v1")`);
    try { symlinkSync("nginx.conf", join(root, "deploy/linked.conf")); } catch { /* no symlinks here */ }
    put("src/big.js", "x".repeat(4 * 1024 * 1024 + 1));
    try { symlinkSync("/etc/hosts", join(root, "src/out.js")); } catch { /* no symlinks here */ }

    it("reports one finding per rule and file, with lines, and skips tests and dependencies", () => {
      const refused = [];
      const fs = scanCryptoInventory(root, { refused });
      const ids = fs.map((f) => `${f.file}:${f.templateId}:${f.severity}`).sort();
      expect(ids).toEqual([
        "deploy/nginx.conf:crypto-classical-tls-groups:low",
        "src/keys.ts:crypto-classical-kex:low",
        "src/keys.ts:crypto-rsa-short-key:medium",
      ]);
      const kex = fs.find((f) => f.templateId === RULES.kex);
      expect(kex.line).toBe(3);
      expect(kex.description).toMatch(/2 places: lines 3, 4/);
      expect(kex.description).toMatch(/harvest now, decrypt later/);
      for (const f of fs) {
        expect(`${f.title} ${f.description} ${f.remediation}`).not.toMatch(/quantum-safe|quantum-proof/i);
        expect(plainWords(f), f.templateId).toBeTruthy();
      }
      // An oversized or linked-out file is named, so the scan is incomplete, never a silent pass.
      expect(refused.map((r) => String(r.path || r.message))).toEqual(expect.arrayContaining([expect.stringMatching(/big\.js/)]));
      expect(fs.every((f) => !["high", "critical"].includes(f.severity))).toBe(true);
    });
  });
});
