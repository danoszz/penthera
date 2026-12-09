/**
 * checkTls keeps Node's certificate validation on and still reports what the
 * handshake showed when Node refuses the certificate: valid, expired,
 * self-signed, wrong-name and untrusted-CA certificates, each with a server
 * that picks the post-quantum hybrid and one that picks a classical group.
 * Offline: local TLS servers on port 0, certificates built in the test.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from "vitest";
import tls from "node:tls";
import net from "node:net";
import { readFileSync } from "node:fs";
import { issueCert } from "./fixtures/tls/cert.js";
import { checkTls } from "../lib/tls.js";
import { runtimePqGroups } from "../lib/tls-pq.js";

const PQ = runtimePqGroups();
// Trusting a test CA for the "valid" case needs tls.setDefaultCACertificates (Node 22.19+, 24.5+).
const CAN_TRUST = typeof tls.setDefaultCACertificates === "function" && typeof tls.getCACertificates === "function";

const ca = issueCert({ cn: "Penthera Test CA", ca: true, days: [-10, 365] });
const otherCa = issueCert({ cn: "Someone Else CA", ca: true, days: [-10, 365] });
const leaf = (opts) => issueCert({ san: ["localhost"], issuer: ca.signer, days: [-1, 90], ...opts });

let savedCAs = null;
beforeAll(() => {
  if (!CAN_TRUST) return;
  savedCAs = tls.getCACertificates("default");
  tls.setDefaultCACertificates([...savedCAs, ca.cert]);
});
afterAll(() => { if (savedCAs) tls.setDefaultCACertificates(savedCAs); });

const servers = [];
const conns = new Set();
afterAll(() => {
  for (const c of conns) c.destroy();
  return Promise.all(servers.map((s) => new Promise((r) => s.close(r))));
});
const track = (s) => s.on("connection", (c) => { conns.add(c); c.on("close", () => conns.delete(c)); });
const serve = (opts) => new Promise((resolve) => {
  const s = tls.createServer(opts, (sock) => sock.end());
  s.on("tlsClientError", () => {});
  track(s);
  servers.push(s);
  s.listen(0, "127.0.0.1", () => resolve(s.address().port));
});

// [name, certificate, chain to serve, needs the test CA trusted, valid, Node's reason, extra finding]
const CERTS = [
  ["valid", leaf(), "", true, true, null, null],
  ["expired", leaf({ days: [-60, -2] }), "", true, false, "CERT_HAS_EXPIRED", "TLS certificate expired"],
  ["self-signed", issueCert({ san: ["localhost"], days: [-1, 90] }), "", false, false, "DEPTH_ZERO_SELF_SIGNED_CERT", null],
  ["wrong name", leaf({ san: ["other.test"] }), "", true, false, "ERR_TLS_CERT_ALTNAME_INVALID", null],
  ["untrusted CA", issueCert({ san: ["localhost"], issuer: otherCa.signer, days: [-1, 90] }), "", false, false, "UNABLE_TO_VERIFY_LEAF_SIGNATURE", null],
  ["untrusted CA, chain served", issueCert({ san: ["localhost"], issuer: otherCa.signer, days: [-1, 90] }), otherCa.cert, false, false, "SELF_SIGNED_CERT_IN_CHAIN", null],
];
const GROUPS = [
  ["X25519MLKEM768", "hybrid", !PQ],
  ["X25519", "classical", false],
];

describe("checkTls with Node's certificate validation on", () => {
  for (const [name, c, chain, needsTrust, valid, reason, extra] of CERTS) {
    for (const [group, status, skipGroup] of GROUPS) {
      const skip = skipGroup || (needsTrust && !CAN_TRUST);
      it.skipIf(skip)(`${name} certificate, server picks ${group}: valid ${valid}, every field read`, async () => {
        const port = await serve({ key: c.key, cert: c.cert + chain, ecdhCurve: group });
        const r = await checkTls("localhost", port, 5000);
        expect(r.error).toBeUndefined();
        expect(r.notRead).toBeUndefined();
        expect(r.valid).toBe(valid);
        expect(r.protocol).toBe("TLSv1.3");
        expect(r.cipher).toMatch(/^TLS_/);
        expect(r.cipherVersion).toBe("TLSv1.3");
        expect(r.subject).toBe("localhost");
        expect(r.fingerprint256).toMatch(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
        expect(r.serialNumber).toMatch(/^[0-9A-F]+$/);
        expect(Number.isInteger(r.daysUntilExpiry)).toBe(true);
        if (PQ) expect(r.keyExchange).toMatchObject({ status, group });
        else expect(r.keyExchange.status).toBe("not-checked");
        const untrusted = r.findings.filter((f) => f.title === "TLS certificate not trusted");
        if (valid) expect(untrusted).toHaveLength(0);
        else expect(untrusted).toEqual([{ severity: "high", title: "TLS certificate not trusted", description: reason }]);
        if (extra) expect(r.findings.some((f) => f.title === extra)).toBe(true);
        expect(r.findings.some((f) => f.templateId === "tls-pq-key-exchange")).toBe(PQ ? status === "classical" : false);
      });
    }
  }

  it("never turns validation off", () => {
    const src = readFileSync(new URL("../lib/tls.js", import.meta.url), "utf8");
    expect(src).not.toMatch(/rejectUnauthorized|NODE_TLS_REJECT_UNAUTHORIZED|checkServerIdentity\s*:/);
  });
});

describe("checkTls when it cannot read the handshake", () => {
  afterEach(() => vi.restoreAllMocks());

  it("keeps the verdict and names the fields it did not read, when Node refuses the certificate first", async () => {
    // A Node.js that verified before any other listener could read the handshake.
    const prepend = tls.TLSSocket.prototype.prependListener;
    vi.spyOn(tls.TLSSocket.prototype, "prependListener").mockImplementation(function (event, fn) {
      return event === "secure" ? this : prepend.call(this, event, fn);
    });
    const c = issueCert({ san: ["localhost"], days: [-1, 90] });
    const port = await serve({ key: c.key, cert: c.cert, ecdhCurve: "X25519" });
    const r = await checkTls("localhost", port, 5000);
    expect(r.valid).toBe(false);
    expect(r.protocol).toBeNull();
    expect(r.notRead).toEqual(["protocol", "cipher", "certificate", "key exchange"]);
    expect(r.keyExchange.status).toBe("not-checked");
    expect(r.findings).toEqual([{ severity: "high", title: "TLS certificate not trusted", description: "DEPTH_ZERO_SELF_SIGNED_CERT" }]);
  });

  it("names Node's verdict from the error code alone, when neither handshake listener ran", async () => {
    // Keep Node's own verifier (onConnectSecure), drop every other "secure" listener.
    const on = tls.TLSSocket.prototype.on;
    const prepend = tls.TLSSocket.prototype.prependListener;
    vi.spyOn(tls.TLSSocket.prototype, "on").mockImplementation(function (event, fn) {
      return event === "secure" && fn.name !== "onConnectSecure" ? this : on.call(this, event, fn);
    });
    vi.spyOn(tls.TLSSocket.prototype, "prependListener").mockImplementation(function (event, fn) {
      return event === "secure" ? this : prepend.call(this, event, fn);
    });
    const c = issueCert({ san: ["localhost"], days: [-1, 90] });
    const port = await serve({ key: c.key, cert: c.cert, ecdhCurve: "X25519" });
    const r = await checkTls("localhost", port, 5000);
    expect(r.valid).toBe(false);
    expect(r.notRead).toEqual(["protocol", "cipher", "certificate", "key exchange"]);
    expect(r.findings).toEqual([{ severity: "high", title: "TLS certificate not trusted", description: "DEPTH_ZERO_SELF_SIGNED_CERT" }]);
  });

  it("reports a certificate date it cannot parse as not read, and keeps everything else", async () => {
    const c = issueCert({ san: ["localhost"], badNotAfter: true });
    const port = await serve({ key: c.key, cert: c.cert, ecdhCurve: "X25519" });
    const r = await checkTls("localhost", port, 5000);
    expect(r.valid).toBe(false);
    expect(r.protocol).toBe("TLSv1.3");
    expect(r.cipher).toMatch(/^TLS_/);
    expect(r.subject).toBe("localhost");
    expect(r).toMatchObject({ validTo: null, daysUntilExpiry: null, notRead: ["certificate dates"] });
    expect(r.findings[0]).toMatchObject({ severity: "high", title: "TLS certificate not trusted" });
    expect(r.findings.some((f) => /expir/i.test(f.title))).toBe(false);
  });

  it("does not hang on a server that never answers the handshake", async () => {
    const silent = net.createServer(() => {});
    track(silent);
    servers.push(silent);
    const port = await new Promise((resolve) => silent.listen(0, "127.0.0.1", () => resolve(silent.address().port)));
    const r = await checkTls("localhost", port, 300);
    expect(r).toMatchObject({ valid: false, error: "Connection timeout" });
  });

  it("reports a refused connection as a connection failure, not a certificate verdict", async () => {
    const s = net.createServer();
    const port = await new Promise((resolve) => s.listen(0, "127.0.0.1", () => resolve(s.address().port)));
    await new Promise((r) => s.close(r));
    const r = await checkTls("localhost", port, 2000);
    expect(r.valid).toBe(false);
    expect(r.findings[0].title).toBe("TLS connection failed");
  });
});
