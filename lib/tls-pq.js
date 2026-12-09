/**
 * Post-quantum readiness of a TLS connection: which key-exchange group the
 * server picked in one ordinary handshake.
 *
 * The client offers what a current browser offers: the hybrid
 * X25519MLKEM768 first (RFC 10024, codepoint 0x11EC), then the classical
 * groups. Key shares go with the first two, as Chrome and Firefox send them,
 * so the server picks by its own preference and no extra round trip is
 * forced. Nothing else is sent; this is the handshake the TLS check makes
 * anyway, with the group list fixed so the answer can be read.
 *
 * How the answer is read (Node 22.20+, 24.5+, 26, OpenSSL 3.5+):
 *   - getEphemeralKeyInfo() names a classical group: { type: "ECDH", name:
 *     "X25519" } or { type: "DH", size: 2048 }. The server chose classical
 *     although a hybrid was offered.
 *   - For an ML-KEM group Node describes nothing: {} or { type, name, size }
 *     all undefined (it has no EC or DH key to describe). Under TLS 1.3, with the list below, the only group that
 *     leaves it empty is X25519MLKEM768, so {} means the hybrid. A future
 *     Node that names the group (a name with MLKEM) is read by its name.
 *   - TLS 1.2 or older has no post-quantum key exchange at all: classical,
 *     whatever this runtime can offer.
 *
 * A runtime whose OpenSSL has no ML-KEM (Node 22 before 22.20, Node 24
 * before 24.5, a system OpenSSL 3.0 to 3.4) cannot offer the hybrid, so a
 * classical answer says nothing about the server: that is "not checked",
 * never "not ready". The same holds when Node cannot report the group at
 * all, or reports one this module does not know.
 */
import tls from "node:tls";

export const PQ_HYBRID_GROUP = "X25519MLKEM768";
// Browser-like: the hybrid and X25519 carry key shares (the leading *, OpenSSL 3.5 syntax).
// X448 and the larger ffdhe groups keep every group of OpenSSL 3.0's default list, so no server
// that the TLS check reached before fails the handshake now.
export const BROWSER_GROUPS = "*X25519MLKEM768:*X25519:P-256:P-384:P-521:X448:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192";
// The same list without key-share marks, for an OpenSSL that reads only plain lists.
const PLAIN_GROUPS = BROWSER_GROUPS.replace(/\*/g, "");

/**
 * The group list this runtime can offer with the hybrid in it, or null.
 * Local only (builds a secure context, no network). `create` is for tests.
 */
export function pqGroupList(create = tls.createSecureContext) {
  // A runtime that accepts any group name (no OpenSSL, or one that ignores the list) cannot be
  // trusted to have offered the hybrid, so a blank key info from it would be a false pass.
  try {
    create({ ecdhCurve: "PENTHERA-NO-SUCH-GROUP" });
    return null;
  } catch {
    // Unknown names are refused: the list below is really applied.
  }
  for (const list of [BROWSER_GROUPS, PLAIN_GROUPS]) {
    try {
      create({ ecdhCurve: list });
      return list;
    } catch {
      // This OpenSSL does not know a group in the list: try the next, then give up.
    }
  }
  return null;
}

let cached;
/** pqGroupList() for this process: it depends on the runtime only, never on a target. */
export function runtimePqGroups() {
  if (cached === undefined) cached = pqGroupList();
  return cached;
}

/** Options to spread into tls.connect or https.request: the browser-like list, when this runtime has it. */
export function pqConnectOptions(groups = runtimePqGroups()) {
  return groups ? { ecdhCurve: groups } : {};
}

const opensslVersion = () => process.versions.openssl || "unknown";
const NOT_OFFERED = () => `this Node.js (${process.version}, OpenSSL ${opensslVersion()}) cannot offer post-quantum key exchange, so a classical answer says nothing about the server. Run the check on Node.js 22.20+, 24.5+ or 26 (OpenSSL 3.5 or later).`;

/**
 * What one finished handshake says about post-quantum key exchange.
 * @param {{protocol: string|null, keyInfo: object|null|undefined, offeredPq: boolean, offeredTls13?: boolean}} read
 *   protocol: socket.getProtocol(); keyInfo: socket.getEphemeralKeyInfo(), or
 *   undefined when the runtime has no such call; offeredPq: whether the
 *   browser-like list with the hybrid was offered on this connection;
 *   offeredTls13: whether the client offered TLS 1.3 (false under
 *   `node --tls-max-v1.2`), without which a TLS 1.2 answer says nothing.
 * @returns {{status: "hybrid"|"classical"|"not-checked", group: string|null, protocol: string|null, reason: string}}
 */
export function keyExchangeVerdict({ protocol, keyInfo, offeredPq, offeredTls13 = true }) {
  const out = (status, group, reason) => ({ status, group, protocol: protocol || null, reason });
  if (!protocol) return out("not-checked", null, "the handshake did not report a TLS version.");
  // TLS 1.2 and older have no post-quantum groups: decided whatever groups this runtime can
  // offer, as long as it offered TLS 1.3 and the server chose the older version.
  if (/^(?:SSLv3|TLSv1(?:\.[012])?)$/.test(protocol)) {
    if (!offeredTls13) return out("not-checked", null, `this Node.js offered at most ${tls.DEFAULT_MAX_VERSION}, so the server could not choose TLS 1.3.`);
    const name = keyInfo?.name || (keyInfo?.type === "DH" ? `DH ${keyInfo.size}` : null);
    return out("classical", name, `the server negotiated ${protocol}; post-quantum key exchange needs TLS 1.3.`);
  }
  if (protocol !== "TLSv1.3") return out("not-checked", null, `the server negotiated ${protocol}, which this check does not know.`);
  if (keyInfo === undefined || keyInfo === null || typeof keyInfo !== "object") {
    return out("not-checked", null, `this Node.js (${process.version}) cannot report the key-exchange group.`);
  }
  const name = typeof keyInfo.name === "string" ? keyInfo.name : "";
  // A Node that names the group: read the name.
  if (/MLKEM|ML-KEM/i.test(name)) return out(offeredPq ? "hybrid" : "not-checked", name, offeredPq ? `the server chose ${name}.` : NOT_OFFERED());
  if (!offeredPq) return out("not-checked", name || null, NOT_OFFERED());
  // Node 26 returns { type: undefined, name: undefined, size: undefined } here; older ones {}.
  const described = Object.values(keyInfo).some((x) => x !== undefined && x !== null && x !== "");
  if (!described) {
    return out("hybrid", PQ_HYBRID_GROUP, `the server chose ${PQ_HYBRID_GROUP}: the only group offered that Node does not describe as ECDH or DH.`);
  }
  if (keyInfo.type === "ECDH" && name) return out("classical", name, `the server chose ${name} although ${PQ_HYBRID_GROUP} was offered.`);
  if (keyInfo.type === "DH") return out("classical", `DH ${keyInfo.size ?? "?"}`, `the server chose finite-field Diffie-Hellman although ${PQ_HYBRID_GROUP} was offered.`);
  return out("not-checked", name || null, `Node.js reported a key exchange this check does not know (${JSON.stringify(keyInfo).slice(0, 80)}).`);
}

/** keyExchangeVerdict for a connected TLS socket. Never throws. */
export function readKeyExchange(socket, offeredPq, offeredTls13 = tls.DEFAULT_MAX_VERSION === "TLSv1.3") {
  let protocol = null, keyInfo;
  try { protocol = socket.getProtocol?.() || null; } catch { /* reported as not checked */ }
  try { keyInfo = typeof socket.getEphemeralKeyInfo === "function" ? socket.getEphemeralKeyInfo() : undefined; } catch { keyInfo = undefined; }
  return keyExchangeVerdict({ protocol, keyInfo, offeredPq, offeredTls13 });
}

export const PQ_FIX = "Most hosts already offer post-quantum key exchange (X25519MLKEM768): Vercel, Cloudflare and other large CDNs negotiate it with current browsers. If yours does not, move the site behind such a CDN or upgrade the server's TLS library: OpenSSL 3.5+, BoringSSL, Go 1.24+, or nginx, Caddy or HAProxy built on one of them. If you pinned a list of TLS groups (ssl_ecdh_curve, ecdhCurve, CurvePreferences), add X25519MLKEM768 to it or remove the pin.";

/**
 * The CLI finding for a classical answer, or null. Low: "harvest now, decrypt
 * later" is a future risk to recorded traffic, not a break today.
 */
export function keyExchangeFinding(kx) {
  if (kx?.status !== "classical") return null;
  return {
    severity: "low",
    title: "Not quantum-ready yet: TLS key exchange is classical",
    description: `The server chose ${kx.group || "a classical group"} for the key exchange (${kx.reason.replace(/\.$/, "")}). Traffic recorded today could be decrypted later by a large quantum computer ("harvest now, decrypt later"). Nothing is broken today; this is a note to plan the move.`,
    remediation: PQ_FIX,
    templateId: "tls-pq-key-exchange",
  };
}
