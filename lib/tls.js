/**
 * TLS/SSL Scanner
 *
 * Checks certificate validity, cipher strength, and protocol version
 * using Node.js built-in `tls` module, zero dependencies.
 *
 * Inspired by: httpx (JARM fingerprinting), testssl.sh, ssl-labs
 */
import tls from "node:tls";
import { X509Certificate, createECDH } from "node:crypto";
import { pqConnectOptions, readKeyExchange, keyExchangeFinding } from "./tls-pq.js";

const WEAK_CIPHERS = new Set([
  "DES-CBC3-SHA", "RC4-SHA", "RC4-MD5", "DES-CBC-SHA",
  "EXP-RC4-MD5", "EXP-DES-CBC-SHA", "EXP-RC2-CBC-MD5",
  "NULL-MD5", "NULL-SHA", "NULL-SHA256",
]);

const WEAK_PROTOCOLS = new Set(["TLSv1", "TLSv1.1", "SSLv3"]);

// EC keys whose private scalar is tiny. eMudhra's P-384 intermediates used
// scalars below 256 (Mozilla bug 2083449, Oct 2026): the public point was
// k·G, so anyone could recover k by trying each one. Trying k = 1..LIMIT-1
// and comparing x-coordinates (which also covers n - k) costs about 10 ms
// on P-256 and 100 ms on P-384, once per process per curve.
const SMALL_SCALAR_LIMIT = 1024;
const EC_CURVES = { "P-256": ["prime256v1", 32], "P-384": ["secp384r1", 48], "P-521": ["secp521r1", 66] };
const smallScalarX = new Map();

function smallScalarTable(crv) {
  if (smallScalarX.has(crv)) return smallScalarX.get(crv);
  const [name, len] = EC_CURVES[crv];
  const ecdh = createECDH(name);
  const scalar = Buffer.alloc(len);
  const table = new Map();
  for (let k = 1; k < SMALL_SCALAR_LIMIT; k++) {
    scalar.writeUInt16BE(k, len - 2);
    ecdh.setPrivateKey(scalar);
    table.set(ecdh.getPublicKey().subarray(1, 1 + len).toString("base64url"), k);
  }
  smallScalarX.set(crv, table);
  return table;
}

/**
 * The private scalar of an EC public key (a KeyObject) when it is below
 * SMALL_SCALAR_LIMIT, up to sign, else null. An honestly generated key lands
 * here with probability about 2^-245 on P-256, so a hit is never a guess.
 */
export function smallPrivateScalar(publicKey) {
  if (publicKey?.asymmetricKeyType !== "ec") return null;
  const jwk = publicKey.export({ format: "jwk" });
  if (!EC_CURVES[jwk.crv]) return null;
  return smallScalarTable(jwk.crv).get(jwk.x) ?? null;
}

/** Certificates in a peer chain (getPeerCertificate(true)) whose key is a small scalar. */
export function weakKeysInChain(cert) {
  const out = [];
  const seen = new Set();
  for (let c = cert, depth = 0; c?.raw && !seen.has(c.fingerprint256); c = c.issuerCertificate, depth++) {
    seen.add(c.fingerprint256);
    let pub;
    try { pub = new X509Certificate(c.raw).publicKey; } catch { continue; }
    if (smallPrivateScalar(pub) === null) continue;
    out.push({ depth, subject: c.subject?.CN || "unknown", issuer: c.issuer?.CN || "unknown", fingerprint256: c.fingerprint256, curve: pub.export({ format: "jwk" }).crv });
  }
  return out;
}

// Codes Node.js gives a certificate it rejects: OpenSSL's chain checks
// (X509_V_ERR_* without the prefix) and Node's own name check. Used only
// when Node's verdict could not be read from the handshake itself.
const CERT_ERROR_CODES = new Set([
  "UNABLE_TO_GET_ISSUER_CERT", "UNABLE_TO_GET_CRL", "UNABLE_TO_DECRYPT_CERT_SIGNATURE",
  "UNABLE_TO_DECRYPT_CRL_SIGNATURE", "UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY", "CERT_SIGNATURE_FAILURE",
  "CRL_SIGNATURE_FAILURE", "CERT_NOT_YET_VALID", "CERT_HAS_EXPIRED", "CRL_NOT_YET_VALID",
  "CRL_HAS_EXPIRED", "ERROR_IN_CERT_NOT_BEFORE_FIELD", "ERROR_IN_CERT_NOT_AFTER_FIELD",
  "ERROR_IN_CRL_LAST_UPDATE_FIELD", "ERROR_IN_CRL_NEXT_UPDATE_FIELD", "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN", "UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "CERT_CHAIN_TOO_LONG", "CERT_REVOKED", "INVALID_CA", "PATH_LENGTH_EXCEEDED", "INVALID_PURPOSE",
  "CERT_UNTRUSTED", "CERT_REJECTED", "HOSTNAME_MISMATCH", "ERR_TLS_CERT_ALTNAME_INVALID",
  // Node's code for an OpenSSL verify error outside its named list (e.g. a CA without keyCertSign).
  "UNSPECIFIED",
]);

/** What one handshake shows, read from a socket whose handshake has finished. */
function readHandshake(socket, offeredPq) {
  return {
    keyExchange: readKeyExchange(socket, offeredPq),
    cert: socket.getPeerCertificate(true),
    protocol: socket.getProtocol(),
    cipher: socket.getCipher(),
  };
}


/**
 * Check TLS configuration for a hostname.
 *
 * @param {string} hostname - Target hostname (no protocol)
 * @param {number} port - Target port (default: 443)
 * @param {number} timeout - Connection timeout in ms
 * @returns {object} TLS scan result
 */
export function checkTls(hostname, port = 443, timeout = 10_000) {
  return new Promise((resolve) => {
    // Node's default certificate validation stays on: a bad certificate ends
    // the connection before any application data is sent. The audit still
    // reports what that handshake showed. When the handshake finishes, Node
    // emits "secure" and its own listener (onConnectSecure, registered by
    // tls.connect) checks the chain and the name: it then either emits
    // "secureConnect" or destroys the socket with the verification error.
    // A listener put in front of Node's reads the certificate, protocol,
    // cipher and key exchange first; one after it reads Node's verdict
    // (socket.authorized, socket.authorizationError). Nothing is written to
    // the socket in between. The group list is a browser's (lib/tls-pq.js),
    // so the same handshake also says whether the server picks post-quantum
    // key exchange.
    const pq = pqConnectOptions();
    const offeredPq = Boolean(pq.ecdhCurve);
    let settled = false;
    let seen = null; // the handshake, read before Node's verification
    let rejected = null; // Node's verdict on a certificate it refused
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    const socket = tls.connect(
      { host: hostname, port, servername: hostname, ...pq },
      () => {
        // Only reached when Node accepted the certificate (authorized).
        const handshake = readHandshake(socket, offeredPq);
        const authorized = socket.authorized;
        const authError = socket.authorizationError || null;
        socket.end();
        finish(tlsResult(handshake, authorized, authError));
      },
    );
    socket.prependListener("secure", () => {
      try { seen = readHandshake(socket, offeredPq); } catch { seen = null; }
    });
    socket.on("secure", () => {
      if (socket.authorized === false) rejected = { authError: socket.authorizationError || null };
    });

    socket.setTimeout(timeout);
    socket.on("timeout", () => {
      socket.destroy();
      finish({
        valid: false,
        protocol: null,
        cipher: null,
        error: "Connection timeout",
        findings: [{
          severity: "medium",
          title: "TLS connection timeout",
          description: `Could not establish TLS connection within ${timeout}ms`,
        }],
      });
    });
    socket.on("error", (err) => {
      if (settled) return;
      // A certificate Node refused: the same result as an accepted
      // handshake, with valid false and Node's reason.
      if (rejected || CERT_ERROR_CODES.has(err?.code)) {
        const authError = rejected?.authError || err?.code || err?.message || null;
        let result = null;
        if (seen?.cert && typeof seen.cert === "object" && Object.keys(seen.cert).length) {
          try { result = tlsResult(seen, false, authError); } catch { result = null; }
        }
        finish(result || unreadResult(authError, seen));
        return;
      }
      finish({
        valid: false,
        protocol: null,
        cipher: null,
        error: err.message,
        findings: [{
          severity: "medium",
          title: "TLS connection failed",
          description: err.message,
        }],
      });
    });
  });
}

/**
 * A certificate Node refused, when the full result could not be built: the
 * handshake was not read (a Node.js that no longer emits "secure" first), or
 * the certificate could not be read (unparseable dates). The verdict stands;
 * what was read is reported, the rest is named in notRead, never guessed.
 */
function unreadResult(authError, seen) {
  const notRead = [];
  const cipher = seen?.cipher?.name || null;
  if (!seen?.protocol) notRead.push("protocol");
  if (!cipher) notRead.push("cipher");
  notRead.push("certificate");
  if (!seen?.keyExchange) notRead.push("key exchange");
  return {
    valid: false,
    protocol: seen?.protocol || null,
    cipher,
    cipherVersion: seen?.cipher?.version || null,
    notRead,
    keyExchange: seen?.keyExchange || { status: "not-checked", group: null, protocol: null, reason: "Node.js rejected the certificate before the handshake could be read." },
    findings: [{
      severity: "high",
      title: "TLS certificate not trusted",
      description: authError || "Certificate validation failed",
    }, ...[keyExchangeFinding(seen?.keyExchange)].filter(Boolean)],
  };
}

/** The result for one finished handshake. */
function tlsResult({ keyExchange, cert, protocol, cipher }, authorized, authError) {
  const now = new Date();
  const validFrom = new Date(cert.valid_from);
  const validTo = new Date(cert.valid_to);
  // Dates Node could not parse are reported as not read, never as a pass or a fail.
  const datesRead = !Number.isNaN(validFrom.getTime()) && !Number.isNaN(validTo.getTime());
  const daysUntilExpiry = datesRead ? Math.floor((validTo - now) / 86400000) : null;

  // Extract SAN (Subject Alternative Names)
  const altNames = cert.subjectaltname
    ? cert.subjectaltname.split(", ").map((s) => s.replace("DNS:", ""))
    : [];

  // Determine findings
  const findings = [];

  if (!authorized) {
    findings.push({
      severity: "high",
      title: "TLS certificate not trusted",
      description: authError || "Certificate validation failed",
    });
  }

  if (datesRead && daysUntilExpiry < 0) {
    findings.push({
      severity: "critical",
      title: "TLS certificate expired",
      description: `Expired ${Math.abs(daysUntilExpiry)} days ago (${validTo.toISOString().slice(0, 10)})`,
    });
  } else if (datesRead && daysUntilExpiry < 30) {
    findings.push({
      severity: "medium",
      title: "TLS certificate expiring soon",
      description: `Expires in ${daysUntilExpiry} days (${validTo.toISOString().slice(0, 10)})`,
    });
  }

  // The private key is never printed: knowing it is trivial is the finding.
  for (const w of weakKeysInChain(cert)) {
    const what = w.depth === 0 ? "TLS certificate" : `CA certificate "${w.subject}" in the served chain`;
    findings.push({
      severity: "critical",
      title: `${what} has a private key anyone can compute`,
      description: `The ${w.curve} public key of ${w.depth === 0 ? `the certificate for ${w.subject}` : `"${w.subject}" (issued by ${w.issuer})`} is k·G for a private scalar k below ${SMALL_SCALAR_LIMIT}, so anyone can recover the private key by trying each k. ${w.depth === 0 ? "Anyone can impersonate this server." : "Anyone can issue certificates that chain through this CA."} This is the flaw in eMudhra's P-384 intermediates (Mozilla bug 2083449, https://bugzilla.mozilla.org/show_bug.cgi?id=2083449). SHA-256 fingerprint ${w.fingerprint256}. ${w.depth === 0 ? "Generate a new key with a vetted library or HSM and replace the certificate." : "Move to a certificate from a different issuing CA and stop serving this one in the chain."}`,
    });
  }

  if (WEAK_PROTOCOLS.has(protocol)) {
    findings.push({
      severity: "high",
      title: `Weak TLS protocol: ${protocol}`,
      description: "TLSv1.0 and TLSv1.1 are deprecated. Use TLSv1.2 or TLSv1.3.",
    });
  }

  if (WEAK_CIPHERS.has(cipher?.name)) {
    findings.push({
      severity: "high",
      title: `Weak cipher suite: ${cipher.name}`,
      description: "This cipher is considered insecure.",
    });
  }

  if (cipher?.name && !cipher.name.includes("GCM") && !cipher.name.includes("CHACHA")) {
    findings.push({
      severity: "low",
      title: `Non-AEAD cipher: ${cipher.name}`,
      description: "Consider using AEAD ciphers (GCM, ChaCha20-Poly1305) for better security.",
    });
  }

  const pqFinding = keyExchangeFinding(keyExchange);
  if (pqFinding) findings.push(pqFinding);

  return {
    valid: authorized,
    protocol,
    cipher: cipher?.name || "unknown",
    cipherVersion: cipher?.version || "unknown",
    issuer: cert.issuer?.O || cert.issuer?.CN || "unknown",
    subject: cert.subject?.CN || "unknown",
    altNames,
    validFrom: datesRead ? validFrom.toISOString() : null,
    validTo: datesRead ? validTo.toISOString() : null,
    daysUntilExpiry,
    serialNumber: cert.serialNumber,
    fingerprint256: cert.fingerprint256,
    keyExchange,
    findings,
    ...(datesRead ? {} : { notRead: ["certificate dates"] }),
  };
}
