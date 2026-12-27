/**
 * POST /api/beta  {"email": "you@example.com"}
 * POST /api/beta  {"email": "you@example.com", "username": "yourname"}
 *
 * The sign-up list of penthera.org/beta. It keeps the address and the day it
 * came in, in one Redis hash (Upstash, over its REST API), and nothing else: no
 * IP address, no referrer, no log line. The answer is the same for a new address
 * and for one that was already there, so nobody can use it to look somebody up.
 *
 * The second form comes after the first one and is optional. It holds a username
 * for that address, in a second hash: the first to ask gets it. Nobody has proved
 * yet that the address is theirs, so a name only becomes an account's when the
 * person answers our email. A username is meant to be public, so "taken" may be
 * said out loud. The address it belongs to never is.
 *
 * The store comes from the environment (Vercel sets both names when it is
 * connected). Without it every request gets a 503, and the page says that
 * nothing was saved.
 */
import { limited, visitorKey } from "./_lib/limit.mjs";

export const KEY = "beta:list";
export const NAMES = "beta:names";
const LIMITS = [{ window: 60_000, max: 5 }, { window: 86_400_000, max: 20 }];
const NAME_LIMITS = [{ window: 60_000, max: 8 }, { window: 86_400_000, max: 20 }];
/** Past this the list is closed until a person looks: no crowd of robots can fill the store. */
export const MAX_ENTRIES = 50_000;
const MAX_BODY = 1024;
/** Ours, or an address on a site that a person shouldn't stand on. */
const RESERVED = new Set("about account accounts abuse admin administrator api app apps assets auth badge beta billing blog contact dashboard demo docs everyone founder help hello home legal login logout mail me media moderator news null official owner penthera postmaster press pricing privacy pro report reports root safe safety sanctuary security settings signin signup staff static status support system team terms test trust undefined user users verified webmaster www you".split(" "));

/** The username as we keep it, or null: 3 to 20 letters, digits or _, starting with a letter. Plain a to z, so two names can't look the same. */
export function cleanName(value) {
  if (typeof value !== "string") return null;
  const name = value.trim().replace(/^@/, "").toLowerCase();
  return /^[a-z][a-z0-9_]{2,19}$/.test(name) ? name : null;
}

/** The address as we keep it, or null. Not a full RFC check: a mail server decides that. */
export function cleanEmail(value) {
  if (typeof value !== "string") return null;
  const email = value.trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@<>"',;:\\()[\]]{1,64}@(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+[\p{L}][\p{L}\p{N}-]{1,62}$/u.test(email)) return null;
  return email;
}

/** The store's address and token, or null. */
export function store(env = process.env) {
  const url = env.KV_REST_API_URL || env.UPSTASH_REDIS_REST_URL;
  const token = env.KV_REST_API_TOKEN || env.UPSTASH_REDIS_REST_TOKEN;
  return url && token ? { url, token } : null;
}

async function readBody(req) {
  if (Number(req.headers["content-length"]) > MAX_BODY) throw new Error("too large");
  // Vercel hands over a parsed body; plain Node (the local preview) a stream.
  if (req.body !== undefined) return typeof req.body === "string" ? JSON.parse(req.body) : req.body;
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > MAX_BODY) throw new Error("too large");
  }
  return JSON.parse(raw);
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers });
  res.end(JSON.stringify(body));
}

/** @param {{env?: object, fetch?: Function, now?: () => number}} opts  For tests only. */
export function createHandler({ env = process.env, fetch: call = fetch, now = Date.now } = {}) {
  return async function handler(req, res) {
    if (req.method !== "POST") return send(res, 405, { error: "Use POST." }, { Allow: "POST" });
    // JSON only: a form on another site can't send this without asking the browser first.
    if (!/^application\/json\b/i.test(String(req.headers["content-type"] || ""))) return send(res, 415, { error: "Send JSON." });
    let body = null;
    try { body = await readBody(req); } catch { /* not JSON, or too large: no address */ }
    const email = cleanEmail(body?.email);
    if (!email) return send(res, 400, { error: "That is not an email address." });
    const claim = body.username !== undefined, name = claim ? cleanName(body.username) : null;
    if (claim && !name) return send(res, 400, { error: "A username has 3 to 20 letters, digits or _, and starts with a letter." });

    const who = visitorKey(String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "").split(",")[0].trim());
    const rule = limited((claim ? NAME_LIMITS : LIMITS).map((l) => [`beta${claim ? "-name" : ""}:${l.window}:${who}`, l]), now());
    if (rule) return send(res, 429, { error: "Too many tries." }, { "Retry-After": String(rule.retryAfter) });

    if (claim && RESERVED.has(name)) return send(res, 409, { error: "That name is taken." });
    const db = store(env);
    if (!db) return send(res, 503, { error: "The list is not open." });
    const ask = async (command) => {
      const r = await call(db.url, {
        method: "POST",
        headers: { Authorization: `Bearer ${db.token}`, "Content-Type": "application/json" },
        body: JSON.stringify(command),
        signal: AbortSignal.timeout(4000),
        redirect: "error",
      });
      const { result } = await r.json();
      if (!r.ok || !Number.isInteger(result)) throw new Error("no answer");
      return result;
    };
    try {
      // Before anything is looked up, so a full list says the same about every address.
      // Only the very last free place could tell something about one address.
      if (await ask(["HLEN", claim ? NAMES : KEY]) >= MAX_ENTRIES) return send(res, 503, { error: "The list is full." });
      const saved = await ask(claim ? ["HSETNX", NAMES, name, email] : ["HSETNX", KEY, email, new Date(now()).toISOString().slice(0, 10)]);
      // 1 is new, 0 was there already. Anything else was not saved.
      if (saved !== 0 && saved !== 1) throw new Error("not saved");
      if (claim && saved === 0) return send(res, 409, { error: "That name is taken." });
    } catch {
      return send(res, 502, { error: "The list did not answer." });
    }
    return send(res, 200, { ok: true });
  };
}

export default createHandler();
