// Runs the library in a real browser: starts a local server for the files, opens the page in
// headless Chrome, waits for the page's report, prints it, and exits non-zero when a check failed.
//
//   node js/test/browser/run.mjs                              the offline run (also in CI)
//   node js/test/browser/run.mjs --live staging-llm.kubetee.ai   also attest a real gateway
//
// Chrome is found at $CHROME, or at the usual places. Nothing is installed or downloaded.

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";

const repo = fileURLToPath(new URL("../../../", import.meta.url));
const roots = { "/js/": join(repo, "js") + sep, "/fixtures/": join(repo, "tests", "fixtures") + sep };
const types = { ".html": "text/html", ".mjs": "text/javascript", ".json": "application/json", ".der": "application/octet-stream" };
const liveAt = process.argv.indexOf("--live");
const live = liveAt > 0 ? process.argv[liveAt + 1] : null;

const chrome = [
  process.env.CHROME,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome",
  "/usr/bin/google-chrome-stable",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
].find((path) => path && existsSync(path));
if (!chrome) {
  console.error("no Chrome found: set CHROME to its path");
  process.exit(2);
}

let finish;
const reported = new Promise((resolve) => (finish = resolve));
const server = createServer((request, response) => {
  const url = new URL(request.url, "http://localhost");
  if (request.method === "POST" && url.pathname === "/result") {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      response.writeHead(204).end();
      finish(JSON.parse(Buffer.concat(chunks).toString("utf8")));
    });
    return;
  }
  for (const [prefix, root] of Object.entries(roots)) {
    if (!url.pathname.startsWith(prefix)) continue;
    const path = normalize(join(root, decodeURIComponent(url.pathname.slice(prefix.length))));
    if (!path.startsWith(root) || !existsSync(path)) break;
    response.writeHead(200, { "content-type": types[extname(path)] ?? "application/octet-stream", "cache-control": "no-store" });
    response.end(readFileSync(path));
    return;
  }
  response.writeHead(404).end("not found");
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const page = `http://127.0.0.1:${port}/js/test/browser/page.html${live ? `?live=${encodeURIComponent(live)}` : ""}`;

const profile = mkdtempSync(join(tmpdir(), "kubetee-e2ee-chrome-"));
const flags = ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions", `--user-data-dir=${profile}`];
// A container without user namespaces (CI) cannot start Chrome's sandbox.
if (process.env.CI) flags.push("--no-sandbox");
const browser = spawn(chrome, [...flags, page], { stdio: "ignore" });

const timeout = new Promise((resolve) => setTimeout(() => resolve(null), 120_000));
const report = await Promise.race([reported, timeout]);
browser.kill();
server.close();
await new Promise((resolve) => setTimeout(resolve, 300));
rmSync(profile, { recursive: true, force: true, maxRetries: 5 });

if (!report) {
  console.error("the page did not report within 120 s");
  process.exit(1);
}
for (const result of report.results) {
  console.log(`${result.ok ? "ok  " : "FAIL"} ${result.name}${result.ok ? ` (${result.ms} ms)` : ""}`);
  if (!result.ok) console.log(result.error.replace(/^/gm, "     "));
}
console.log("timings:", JSON.stringify(report.timings, null, 2));
console.log(report.userAgent);
process.exit(report.ok ? 0 : 1);
