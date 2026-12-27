/**
 * POST /api/check  {"url": "example.com", "consent": true}
 *
 * penthera.org's live quick check, described in /openapi.json, under the
 * terms at https://penthera.org/terms. Passive only: what a browser loads
 * anyway (api/_lib/tier1.mjs). There is no deeper scan online; that runs with
 * npx penthera on the user's own machine.
 *
 * Abuse guards, all in memory and per instance, so each instance counts on its
 * own. Nothing here is global: that takes a rate-limit rule in the Vercel
 * firewall, set in its dashboard. A consent affirmation in every request, 6
 * checks a minute and 40 a day per visitor (an IPv6 visitor is their /64), 30
 * an hour per target site (its registrable domain, so subdomains share it),
 * the target's own opt-out (robots.txt, in tier1.mjs), and CPU_MS for our own
 * rules on one page. A redirect to another site counts against that site and
 * finds its opt-out too. Nothing is stored or logged; the
 * URL travels in the body, so it never appears in request logs. Every
 * request to the target goes through the guard in api/_lib/guard.mjs.
 *
 * The report, which the page renders:
 *   { url, tier: "passive", score, verdict, redirects[], scope,
 *     categories: [{ id, label, passed, total }],
 *     checks: [{ id, category, passed, severity, title, evidence, fix, verify, weight }] }
 */
import { parseTarget, CheckError } from "./_lib/guard.mjs";
import { passiveReport, ungraded } from "./_lib/tier1.mjs";
import { limited, visitorKey, MAX_KEYS } from "./_lib/limit.mjs";
import { siteKey } from "./_lib/site.mjs";

const MINUTE = 60_000, HOUR = 60 * MINUTE, DAY = 24 * HOUR;
export const LIMITS = [
  { key: "ip", window: MINUTE, max: 6, hint: "Wait a minute." },
  { key: "ip", window: DAY, max: 40, hint: "Come back tomorrow." },
  { key: "host", window: HOUR, max: 30, hint: "This site was checked often in the last hour; try again later." },
];
/**
 * The limits above, for agents to pace themselves. Policy only: each instance
 * counts on its own, so a remaining count could be false and none is sent.
 */
export const RATE_LIMIT_POLICY = LIMITS.map((l) => `"${l.key}-${l.window / 1000}s";q=${l.max};w=${l.window / 1000}`).join(", ");
export { limited, visitorKey, MAX_KEYS, siteKey };

/** How long our rules may spend on one page. An ordinary page takes a small part of it. */
const CPU_MS = 2000;

function send(res, status, body) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "RateLimit-Policy": RATE_LIMIT_POLICY,
  });
  res.end(JSON.stringify(body));
}

const fail = (res, e) => send(res, e.status, { error: { code: e.code, message: e.message, hint: e.hint } });

async function readBody(req) {
  // Vercel hands over a parsed body; plain Node (the local preview) a stream.
  if (Number(req.headers["content-length"]) > 4096) throw new CheckError("too_large", "The request body is too large.", 413, "Send only {\"url\": \"…\"}.");
  if (req.body !== undefined) return typeof req.body === "string" ? JSON.parse(req.body || "{}") : req.body;
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 4096) throw new CheckError("too_large", "The request body is too large.", 413, "Send only {\"url\": \"…\"}.");
  }
  return JSON.parse(raw || "{}");
}

const ownOrigin = (req) => {
  try {
    const { host } = new URL(String(req.headers.origin));
    return host === req.headers.host || host === req.headers["x-forwarded-host"];
  } catch { return false; }
};

/** @param {{lookup?: Function, allowPrivate?: boolean, anyPort?: boolean, now?: number}} opts  For tests only. */
export function createHandler(opts = {}) {
  return async function handler(req, res) {
    if (req.method !== "POST") {
      res.setHeader?.("Allow", "POST");
      return fail(res, new CheckError("method_not_allowed", "Use POST with a JSON body.", 405, "POST /api/check with {\"url\": \"example.com\", \"consent\": true}. See /openapi.json."));
    }

    // A page on another site could otherwise spend its visitors' checks. Browsers send this header; tools don't.
    // A browser that doesn't still sends Origin.
    const from = req.headers["sec-fetch-site"];
    const foreign = from ? /^cross-site$/i.test(String(from)) : req.headers.origin !== undefined && !ownOrigin(req);
    if (foreign) {
      return fail(res, new CheckError("cross_site", "Another website sent this request.", 403, "Use the check on https://penthera.org, or call the API from a tool or your own server."));
    }

    let body;
    try {
      body = await readBody(req);
    } catch (e) {
      return fail(res, e instanceof CheckError ? e : new CheckError("invalid_json", "The body is not JSON.", 400, "Send {\"url\": \"example.com\", \"consent\": true}."));
    }
    if (body?.consent !== true) {
      return fail(res, new CheckError("consent_required", "Confirm that you own this site or are authorized to test it.", 400, "Send \"consent\": true, which means you own the site or have permission to test it and accept https://penthera.org/terms."));
    }

    try {
      const typed = String(body?.url ?? "");
      const target = parseTarget(typed);
      const ip = visitorKey(String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "").split(",")[0].trim());
      const host = siteKey(target.hostname);
      const count = (entries) => {
        const rule = limited(entries, opts.now);
        if (!rule) return;
        res.setHeader?.("Retry-After", String(rule.retryAfter));
        throw new CheckError("rate_limited", "Too many checks.", 429, `${rule.hint} Or run npx penthera <url> on your own machine.`);
      };
      count([[`ip:m:${ip}`, LIMITS[0]], [`ip:d:${ip}`, LIMITS[1]], [`host:${host}`, LIMITS[2]]]);
      const sites = new Set([host]);
      const onHopUrl = (u) => {
        const site = siteKey(u.hostname);
        if (sites.has(site)) return;
        sites.add(site);
        count([[`host:${site}`, LIMITS[2]]]);
      };
      const report = await passiveReport(target, { cpuMs: CPU_MS, ...opts, typed, onHopUrl });
      return send(res, 200, report.refused ? ungraded(report) : report);
    } catch (e) {
      if (e instanceof CheckError) return fail(res, e);
      return fail(res, new CheckError("internal", "The check failed on our side.", 500, "Try again, or run npx penthera <url> on your own machine."));
    }
  };
}

export default createHandler();
