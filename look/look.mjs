/**
 * Runs in the customer's own GitHub: look at the app, make the note, send it.
 * GitHub signs a proof of which project this is, so nobody needs a key or a password.
 */
import { spawn } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { buildNote } from "./note.mjs";
import { unreadText } from "./unread.mjs";

const { APP, SEND_TO, RUNNER_TEMP, GITHUB_STEP_SUMMARY, ENGINE_DIR } = process.env;
const engineDir = ENGINE_DIR || join(dirname(fileURLToPath(import.meta.url)), "..");
const reportFile = join(RUNNER_TEMP, `penthera-${process.pid}.json`);
const attempt = async (fn) => { try { return await fn(); } catch { return null; } };

/** The scan never gets the means to ask GitHub for a proof. Its own output stays out of the log. */
const scan = () => new Promise((done) => {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(ACTIONS_|GITHUB_TOKEN|NODE_OPTIONS)/.test(k)));
  const child = spawn(process.execPath, [join(engineDir, "bin/penthera.js"), ".", "-o", reportFile], { env, stdio: "ignore", timeout: 600_000, killSignal: "SIGKILL" });
  child.on("error", () => done(-1));
  child.on("exit", (code) => done(code ?? -1));
});

const exitCode = await scan();
const engine = (await attempt(() => JSON.parse(readFileSync(join(engineDir, "package.json"), "utf8")).version)) ?? "0.0.0";
const from = (file) => attempt(() => import(pathToFileURL(join(engineDir, file)).href));
const bucketOf = (await from("src/report/counts.js"))?.bucketOf, fileCoverage = (await from("lib/coverage.js"))?.fileCoverage;
const unread = await attempt(() => { const { files } = fileCoverage(".", {}); return unreadText(".", (rel) => files.get(rel)?.secrets === "examined"); });
const report = await attempt(() => JSON.parse(readFileSync(reportFile, "utf8")));
const note = (await attempt(() => buildNote(report, { engine, bucketOf, exitCode, unread }))) ?? { v: 1, engine: "0.0.0", outcome: "couldnt", why: "report" };
const body = JSON.stringify({ app: APP, ...note });

// Everybody can read this log when the project is public, or becomes public later. So we don't print what we found.
const shown = JSON.stringify({ app: APP, ...note, ...(note.kinds ? { aside: "a count", kinds: "which kinds are open, and how many. Not printed, because others may read this log" } : {}) });
const text = "This is the whole note we send:";
const proof = "With it goes GitHub's signed proof of which project this is: its name, owner, branch and commit, and who started this run. We keep the name, the numbers of the project, its owner and this run, and the branch.";
console.log(`${text}\n${shown}\n${proof}`);
if (GITHUB_STEP_SUMMARY) await attempt(() => appendFileSync(GITHUB_STEP_SUMMARY, `### Penthera looked at your app\n\n${text}\n\n\`\`\`json\n${shown}\n\`\`\`\n\n${proof}\n`));

async function send() {
  const answer = await fetch(`${process.env.ACTIONS_ID_TOKEN_REQUEST_URL}&audience=${encodeURIComponent(SEND_TO)}`, {
    headers: { authorization: `Bearer ${process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` }, signal: AbortSignal.timeout(10_000),
  });
  if (!answer.ok) return 0;
  const { value } = await answer.json();
  const res = await fetch(SEND_TO, {
    method: "POST", redirect: "error", signal: AbortSignal.timeout(15_000),
    headers: { authorization: `Bearer ${value}`, "content-type": "application/json" }, body,
  });
  return res.status;
}

let status = 0;
const again = () => status === 0 || status === 429 || status >= 500;
for (let i = 0; i < 4 && again(); i++) {
  if (i) await new Promise((r) => setTimeout(r, Number(process.env.WAIT_MS ?? 2_000) * 4 ** (i - 1)));
  status = (await attempt(send)) ?? 0;
}
if (status >= 200 && status < 300) console.log("Sent.");
else if (status === 404) console.log("::notice::This project isn't connected to Penthera. If it's a copy of somebody else's project, you can delete .github/workflows/penthera.yml.");
else if (again()) console.log("::warning::We couldn't reach Penthera, so the result didn't arrive. We try again at the next look.");
else {
  console.log(`::error::Penthera didn't accept the note (${status}). Connect this project again.`);
  process.exitCode = 1;
}
