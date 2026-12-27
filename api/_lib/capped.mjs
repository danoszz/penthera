/**
 * A hard limit on the time our own code may spend reading somebody else's page.
 *
 * The rules are regular expressions, and a page can be written so that one of
 * them takes minutes. The request budget can't stop that: it only looks between
 * requests. node:vm can: its timeout ends running code, a regular expression
 * included. The functions here are our own, so this is a clock, not a sandbox.
 */
import vm from "node:vm";
import { CheckError } from "./guard.mjs";

const context = vm.createContext(Object.create(null));
const call = new vm.Script("work()");

/**
 * One allowance for a whole report: every call spends from the same `ms`.
 * @param {number} ms
 * @returns {<T>(work: () => T) => T}  synchronous work only
 */
export function capped(ms) {
  let left = ms;
  return (work) => {
    const start = performance.now();
    context.work = work;
    try {
      return call.runInContext(context, { timeout: Math.max(1, Math.floor(left)) });
    } catch (e) {
      if (e?.code !== "ERR_SCRIPT_EXECUTION_TIMEOUT") throw e;
      throw new CheckError("too_slow", "This page takes too long to read here.", 422, "Run npx penthera <url> on your own machine.");
    } finally {
      context.work = undefined;
      left -= performance.now() - start;
    }
  };
}
