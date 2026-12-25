/**
 * Does a route name an action, such as /api/cron/cleanup or /users/{id}/delete?
 * Some apps act on a plain GET (Vercel Cron calls jobs that way), so a scan
 * that only reads neither guesses such paths nor visits the ones in the app's
 * OpenAPI file. It goes by the name and by these words only: an app that
 * changes data on a GET with another name still does so when it is visited.
 */
const ACTIONS = new Set((
  "delete remove destroy drop erase purge wipe truncate clear flush clean cleanup reset deleteall clearcache "
  + "cancel revoke rotate refresh regenerate revalidate deactivate activate disable enable toggle lock unlock "
  + "approve reject accept decline confirm archive unarchive restore duplicate clone merge create update insert "
  + "cron cronjob cronjobs run execute trigger sync reindex digest seed migrate start stop restart reboot shutdown kill terminate "
  + "send resend publish unpublish generate import subscribe unsubscribe unlink refund pay charge transfer withdraw "
  + "logout signout logoff endsession"
).split(" "));

/** Parameters that tell a route what to do: /items?action=delete, ?reset=1. */
const ACTION_PARAMS = new Set("action cmd command method do func function handler operation task step mode grant deny allow block ban".split(" "));

/** The words in one path segment: deleteUser, DELETEUser, delete-user and delete2 all give delete. */
function wordsOf(segment) {
  return segment.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z])([A-Z][a-z])/g, "$1 $2").replace(/([a-zA-Z])(\d)/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

/**
 * A route as it goes over the wire: new URL drops a tab and resolves "..".
 * The names in {braces} go, because {run_id} is an id and not an action.
 * @param {string} route a path or an OpenAPI template
 */
export function plainRoute(route) {
  const path = String(route).replace(/\{[^{}]*\}/g, "{}");
  try {
    const { pathname, search } = new URL(`http://x${path.startsWith("/") ? "" : "/"}${path}`);
    return pathname + search;
  } catch { return path; }
}

/** @param {string} route a path or an OpenAPI template */
export function actionPath(route) {
  return plainRoute(route).split("/").some((segment) => {
    let s = segment;
    try { s = decodeURIComponent(segment); } catch { /* keep it as written */ }
    const words = wordsOf(s);
    return words.some((w, i) => ACTIONS.has(w) || ((w === "log" || w === "sign" || w === "opt") && words[i + 1] === "out"));
  });
}

/** @param {string} name */
export function actionParam(name) {
  return ACTION_PARAMS.has(name.toLowerCase()) || wordsOf(name).some((w) => ACTIONS.has(w));
}

/**
 * Everything a run left out: `routes` as plainRoute writes them, and `params`.
 * It sits on `result.egress` under a symbol, so the comparison has the full
 * list and the JSON report only the short one in `skippedActions`.
 */
export const LEFT_OUT = Symbol("left out");

/** The checks that skip an address or a parameter because its name says it acts. */
const SKIPPING = new Set(["openapi-scan", "idor-probe", "client-auth-probe", "template", "cors-check", "framework-check", "param-discovery"]);

/**
 * Did this run leave out what an older finding is about? Then the finding is
 * not resolved, because nothing looked at it again. It goes by what the run
 * left out, never by the words in the finding.
 * @param {{ source?: string, title?: string, url?: string|null, description?: string }} finding
 * @param {{ target?: string, egress?: object|null }} [result] this run
 */
export function notCheckedAgain(finding, result) {
  const leftOut = result?.egress?.[LEFT_OUT];
  if (!leftOut || !SKIPPING.has(finding.source)) return false;
  const title = String(finding.title ?? "");
  // Up to 2.6.0 the IDOR check sent these. No scan does now.
  if (finding.source === "idor-probe" && /^IDOR\/BOLA: (?:PUT|PATCH|DELETE) /.test(title)) return true;
  // The listing check is the only template that skips.
  if (finding.source === "template" && title !== "Browsable directory listing") return false;
  if (finding.source === "param-discovery" && leftOut.params.size) {
    // A record written before 2.6.1 doesn't hold the names, so nobody knows.
    if (typeof finding.description !== "string") return true;
    if (finding.description.replace(/^Active params:/, "").split(",").some((p) => leftOut.params.has(p.trim()))) return true;
  }
  // The title has the route as the app wrote it, /runs/{run_id}. The url has /runs/1.
  const at = title.indexOf(" /");
  if (at !== -1) return leftOut.routes.has(plainRoute(title.slice(at + 1)));
  try {
    // A run over a site and a folder names both: "https://app.example + ./app".
    const target = /https?:\/\/\S+/.exec(result.target)[0];
    const base = new URL(target).pathname.replace(/\/$/, "");
    const { pathname, search } = new URL(finding.url, target);
    return leftOut.routes.has((pathname.startsWith(`${base}/`) ? pathname.slice(base.length) : pathname) + search);
  } catch { return false; }
}
