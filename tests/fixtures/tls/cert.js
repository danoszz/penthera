/**
 * A self-signed X.509 certificate built in plain Node (crypto has no
 * certificate builder): just enough DER for a TLS server in tests. The key
 * can be given as a private scalar, so a test can serve a certificate whose
 * private key is deliberately tiny, the eMudhra flaw.
 */
import { createECDH, createPrivateKey, createPublicKey, sign, generateKeyPairSync, randomBytes } from "node:crypto";

const CURVES = { "P-256": ["prime256v1", 32, "sha256", "2a8648ce3d040302"], "P-384": ["secp384r1", 48, "sha384", "2a8648ce3d040303"] };

const len = (n) => (n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]));
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};
const seq = (...p) => tlv(0x30, ...p);
const oid = (hex) => tlv(0x06, Buffer.from(hex, "hex"));
const utcTime = (d) => tlv(0x17, Buffer.from(`${d.toISOString().slice(2, 19).replace(/[-T:]/g, "")}Z`));
const name = (cn) => seq(tlv(0x31, seq(oid("550403"), tlv(0x0c, Buffer.from(cn)))));

/** An EC key pair; with `scalar`, the private key is that integer. */
export function ecKeyPair(crv = "P-384", scalar = null) {
  if (scalar === null) return generateKeyPairSync("ec", { namedCurve: crv });
  const [curve, size] = CURVES[crv];
  const d = Buffer.alloc(size);
  d.writeUInt32BE(scalar, size - 4);
  const ecdh = createECDH(curve);
  ecdh.setPrivateKey(d);
  const pub = ecdh.getPublicKey();
  const jwk = { kty: "EC", crv, x: pub.subarray(1, 1 + size).toString("base64url"), y: pub.subarray(1 + size).toString("base64url") };
  return {
    privateKey: createPrivateKey({ key: { ...jwk, d: d.toString("base64url") }, format: "jwk" }),
    publicKey: createPublicKey({ key: jwk, format: "jwk" }),
  };
}

/** PEM key and certificate for a self-signed v1 certificate. */
export function selfSignedCert({ cn = "localhost", crv = "P-384", scalar = null } = {}) {
  const { privateKey, publicKey } = ecKeyPair(crv, scalar);
  const [, , hash, sigOid] = CURVES[crv];
  const alg = seq(oid(sigOid));
  const now = Date.now();
  const tbs = seq(
    tlv(0x02, Buffer.from([0x01])),
    alg,
    name(cn),
    seq(utcTime(new Date(now - 86400000)), utcTime(new Date(now + 30 * 86400000))),
    name(cn),
    publicKey.export({ type: "spki", format: "der" }),
  );
  const sig = sign(hash, tbs, privateKey);
  const der = seq(tbs, alg, tlv(0x03, Buffer.from([0]), sig));
  const b64 = der.toString("base64").match(/.{1,64}/g).join("\n");
  return {
    key: privateKey.export({ type: "pkcs8", format: "pem" }),
    cert: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
  };
}

const ext = (oidHex, critical, value) => seq(oid(oidHex), ...(critical ? [tlv(0x01, Buffer.from([0xff]))] : []), tlv(0x04, value));

/**
 * PEM key and certificate for a v3 certificate: a CA (`ca: true`), or a leaf
 * with DNS names in `san`. Signed by `issuer` ({ cn, privateKey } of a CA
 * from this function), or by itself when there is none. `days` is the
 * validity window in days from now, e.g. [-60, -1] for one that expired;
 * `badNotAfter` writes a notAfter date no parser can read.
 */
export function issueCert({ cn = "localhost", crv = "P-256", san = [], ca = false, issuer = null, days = [-1, 30], badNotAfter = false } = {}) {
  const { privateKey, publicKey } = ecKeyPair(crv);
  const signer = issuer || { cn, privateKey, crv };
  const [, , hash, sigOid] = CURVES[signer.crv];
  const alg = seq(oid(sigOid));
  const now = Date.now();
  const serial = randomBytes(8);
  serial[0] = (serial[0] & 0x7f) | 0x01;
  const exts = [];
  if (ca) exts.push(ext("551d13", true, seq(tlv(0x01, Buffer.from([0xff])))));
  if (ca) exts.push(ext("551d0f", true, tlv(0x03, Buffer.from([0x01, 0x06])))); // keyCertSign, cRLSign
  if (san.length) exts.push(ext("551d11", false, seq(...san.map((n) => tlv(0x82, Buffer.from(n))))));
  const tbs = seq(
    tlv(0xa0, tlv(0x02, Buffer.from([0x02]))),
    tlv(0x02, serial),
    alg,
    name(signer.cn),
    seq(utcTime(new Date(now + days[0] * 86400000)), badNotAfter ? tlv(0x17, Buffer.from("ZZZZZZZZZZZZZ")) : utcTime(new Date(now + days[1] * 86400000))),
    name(cn),
    publicKey.export({ type: "spki", format: "der" }),
    ...(exts.length ? [tlv(0xa3, seq(...exts))] : []),
  );
  const sig = sign(hash, tbs, signer.privateKey);
  const der = seq(tbs, alg, tlv(0x03, Buffer.from([0]), sig));
  const b64 = der.toString("base64").match(/.{1,64}/g).join("\n");
  return {
    key: privateKey.export({ type: "pkcs8", format: "pem" }),
    cert: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
    signer: { cn, privateKey, crv },
  };
}
