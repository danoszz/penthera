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

/** @param {string} pathname a path or an OpenAPI template */
export function actionPath(pathname) {
  return pathname.split("/").some((segment) => {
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
 * An older report holds a finding this scan could not check again, because it
 * leaves addresses that name an action alone. Such a finding isn't resolved.
 * @param {{ url?: string|null, file?: string }} finding
 * @param {{ target?: string, egress?: { readOnly?: boolean }|null }} [result] this run
 */
export function notCheckedAgain(finding, result) {
  if (!result?.egress?.readOnly || !finding.url || finding.file) return false;
  try {
    // A run over a site and a folder names both: "https://app.example + ./app".
    const target = /https?:\/\/\S+/.exec(result.target)[0];
    const base = new URL(target).pathname.replace(/\/?$/, "/");
    const { pathname } = new URL(finding.url, target);
    // An app that lives under /run/ has that word in every address.
    return actionPath(pathname.startsWith(base) ? pathname.slice(base.length) : pathname);
  } catch { return false; }
}
