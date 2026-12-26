/**
 * POST /api/beta  {"email": "you@example.com"}
 *
 * The sign-up list of penthera.org/beta. It keeps the address and the day it
 * came in, in one Redis hash (Upstash, over its REST API), and nothing else: no
 * IP address, no referrer, no log line. The answer is the same for a new address
 * and for one that was already there, so nobody can use it to look somebody up.
 *
 * The store comes from the environment (Vercel sets both names when it is
 * connected). Without it every request gets a 503, and the page says that
 * nothing was saved.
 */
import { limited, visitorKey } from "./_lib/limit.mjs";

export const KEY = "beta:list";
const LIMITS = [{ window: 60_000, max: 5 }, { window: 86_400_000, max: 20 }];
const MAX_BODY = 1024;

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
    let email = null;
    try { email = cleanEmail((await readBody(req))?.email); } catch { /* not JSON, or too large: no address */ }
    if (!email) return send(res, 400, { error: "That is not an email address." });

    const who = visitorKey(String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "").split(",")[0].trim());
    const rule = limited(LIMITS.map((l) => [`beta:${l.window}:${who}`, l]), now());
    if (rule) return send(res, 429, { error: "Too many tries." }, { "Retry-After": String(rule.retryAfter) });

    const db = store(env);
    if (!db) return send(res, 503, { error: "The list is not open." });
    try {
      const r = await call(db.url, {
        method: "POST",
        headers: { Authorization: `Bearer ${db.token}`, "Content-Type": "application/json" },
        body: JSON.stringify(["HSETNX", KEY, email, new Date(now()).toISOString().slice(0, 10)]),
        signal: AbortSignal.timeout(8000),
        redirect: "error",
      });
      const answer = await r.json();
      // 1 is new, 0 was there already. Anything else was not saved.
      if (!r.ok || (answer.result !== 0 && answer.result !== 1)) throw new Error("not saved");
    } catch {
      return send(res, 502, { error: "The list did not answer." });
    }
    return send(res, 200, { ok: true });
  };
}

export default createHandler();
