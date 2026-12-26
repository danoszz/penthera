/**
 * Rate limits for the site's functions, in memory and per instance: each
 * instance counts on its own. Nothing is written down.
 */
import { ipv6Groups } from "../../lib/net/ip.js";

const hits = new Map();
/** Keys kept per instance. Past this, the oldest go first, so a full store never lifts every limit at once. */
export const MAX_KEYS = 20_000;

/** Who is asking: the address, or an IPv6 address's /64, which one person usually holds whole. */
export function visitorKey(address) {
  const g = ipv6Groups(address);
  return g ? `${g.slice(0, 4).map((x) => x.toString(16)).join(":")}::/64` : address;
}

/**
 * The rule one more hit would pass, with the seconds until every rule lets it
 * through: the largest wait when several are full. Records the hit otherwise.
 */
export function limited(entries, now = Date.now()) {
  let worst = null;
  for (const [key, rule] of entries) {
    const list = (hits.get(key) || []).filter((t) => now - t < rule.window);
    if (list.length < rule.max) continue;
    const retryAfter = Math.ceil((list[0] + rule.window - now) / 1000);
    if (!worst || retryAfter > worst.retryAfter) worst = { ...rule, retryAfter };
  }
  if (worst) return worst;
  for (const [key, rule] of entries) {
    const list = (hits.get(key) || []).filter((t) => now - t < rule.window);
    list.push(now);
    hits.delete(key);  // re-inserted last, so the map stays in order of use
    hits.set(key, list);
  }
  for (const key of hits.keys()) {
    if (hits.size <= MAX_KEYS) break;
    hits.delete(key);
  }
  return null;
}
