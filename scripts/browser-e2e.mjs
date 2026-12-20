#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 opsctl contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Local browser smoke test for the invite portal. Uses only Node 22 built-ins
// plus a chromium/chrome binary. Not wired to CI on purpose.
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import net from "node:net";

const root = resolve(import.meta.dirname, "..");
const bin = process.env.PORTAL_BIN || [
  join(root, "target/debug/matrix-invite-portal"),
  join(root, "target/release/matrix-invite-portal"),
].find((path) => existsSync(path));
const chromium = process.env.CHROMIUM || ["chromium", "chromium-browser", "google-chrome"].find((cmd) =>
  spawnSync("sh", ["-c", `command -v ${cmd}`]).status === 0,
);
if (!bin) throw new Error("portal binary not found; run cargo build first");
if (!chromium) throw new Error("chromium not found; set CHROMIUM");
if (typeof WebSocket !== "function") throw new Error("Node 22+ is required (global WebSocket)");

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const freePort = () =>
  new Promise((done, fail) => {
    const server = net.createServer();
    server.on("error", fail);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => done(port));
    });
  });

const tmp = mkdtempSync(join(tmpdir(), "portal-e2e-"));
const port = await freePort();
const cdpPort = await freePort();
const adminToken = "e2e-admin-token";
const base = `http://127.0.0.1:${port}`;
const portal = spawn(bin, [], {
  env: {
    ...process.env,
    PORT: String(port),
    DATABASE_PATH: join(tmp, "db.sqlite3"),
    ADMIN_TOKEN: adminToken,
    SYNAPSE_ADMIN_API_BASE_URL: "http://127.0.0.1:9/_synapse/admin",
    SYNAPSE_REGISTRATION_SHARED_SECRET: "devsecret",
    SYNAPSE_ADMIN_ACCESS_TOKEN: "devadmin",
    HOMESERVER_URL: "https://matrix.example.com",
    INFO_WEBSITE_URL: "https://example.com/help",
    PUBLIC_BASE_URL: base,
  },
  stdio: ["ignore", "pipe", "pipe"],
});
let browser;
const failures = [];
const check = (name, ok, detail = "") => {
  if (!ok) {
    failures.push(`${name}${detail ? `: ${detail}` : ""}`);
    console.error(`FAIL ${name}${detail ? `: ${detail}` : ""}`);
  } else {
    console.log(`ok   ${name}`);
  }
};

async function waitFor(url, label) {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch {}
    await sleep(100);
  }
  throw new Error(`timeout waiting for ${label}`);
}

try {
  await waitFor(`${base}/health`, "portal");
  const auth = { authorization: `Bearer ${adminToken}`, "content-type": "application/json" };
  const invite = await (await fetch(`${base}/admin/invites`, {
    method: "POST",
    headers: auth,
    body: JSON.stringify({ created_by: "e2e", note: "e2e", expires_in_hours: 2, use_limit: 1 }),
  })).json();
  const reset = await (await fetch(`${base}/admin/password-resets`, {
    method: "POST",
    headers: auth,
    body: JSON.stringify({ user_id: "@e2e:example.com", created_by: "e2e", expires_in_hours: 2 }),
  })).json();
  const inviteToken = invite.invite_url.split("/").pop();
  const resetToken = reset.reset_url.split("/").pop();

  browser = spawn(chromium, [
    "--headless=new",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    `--remote-debugging-port=${cdpPort}`,
    `--user-data-dir=${join(tmp, "chrome")}`,
    "about:blank",
  ], { stdio: "ignore" });
  await waitFor(`http://127.0.0.1:${cdpPort}/json/version`, "chromium");
  const target = await (await fetch(`http://127.0.0.1:${cdpPort}/json/new?about:blank`, { method: "PUT" })).json();
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((done, fail) => {
    socket.onopen = done;
    socket.onerror = fail;
  });
  let nextId = 0;
  const pending = new Map();
  socket.onmessage = (event) => {
    const message = JSON.parse(event.data);
    if (message.id && pending.has(message.id)) {
      const { done, fail } = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) fail(new Error(JSON.stringify(message.error)));
      else done(message.result);
    }
  };
  const cdp = (method, params = {}) =>
    new Promise((done, fail) => {
      nextId += 1;
      pending.set(nextId, { done, fail });
      socket.send(JSON.stringify({ id: nextId, method, params }));
    });
  const evaluate = async (expression) => {
    const result = await cdp("Runtime.evaluate", { expression, returnByValue: true });
    return result.result.value;
  };
  await cdp("Page.enable");
  await cdp("Runtime.enable");
  const open = async (url) => {
    await cdp("Page.navigate", { url });
    await sleep(350);
  };

  const pages = [
    ["invite intro", `${invite.invite_url}`, "Join matrix.example.com · Matrix"],
    ["invite form", `${invite.invite_url}?step=form`, "Join matrix.example.com · Matrix"],
    ["invite summary", `${invite.invite_url}?step=summary`, "Join matrix.example.com · Matrix"],
    ["reset intro", `${reset.reset_url}`, "Reset password · matrix.example.com"],
    ["reset form", `${reset.reset_url}?step=form`, "Reset password · matrix.example.com"],
    ["reset summary", `${reset.reset_url}?step=summary`, "Reset password · matrix.example.com"],
  ];
  for (const [label, url, title] of pages) {
    for (const [width, scheme] of [[360, "light"], [360, "dark"], [1200, "light"], [1200, "dark"]]) {
      await cdp("Emulation.setDeviceMetricsOverride", {
        width, height: 900, deviceScaleFactor: 1, mobile: width < 500,
      });
      await cdp("Emulation.setEmulatedMedia", {
        features: [{ name: "prefers-color-scheme", value: scheme }],
      });
      await open(url);
      const state = JSON.parse(await evaluate(`(() => {
        const box = document.querySelector(".brand-matrix");
        const svg = box && box.querySelector("svg");
        const cr = box && box.getBoundingClientRect();
        const sr = svg && svg.getBoundingClientRect();
        return JSON.stringify({
          title: document.title,
          bg: getComputedStyle(document.body).backgroundColor,
          clip: cr && sr ? sr.width > cr.width + 0.5 || sr.height > cr.height + 0.5 : true,
          ratio: cr && sr ? Number((cr.width / cr.height).toFixed(2)) : 0,
          overflow: document.documentElement.scrollWidth > innerWidth + 1,
          local: document.documentElement.innerHTML.includes("localStorage"),
          platforms: document.querySelectorAll(".platform").length,
        });
      })()`));
      const key = `${label} ${width} ${scheme}`;
      check(`${key} title`, state.title === title, state.title);
      check(`${key} mark unclipped`, !state.clip && state.ratio === 1, `clip=${state.clip} ratio=${state.ratio}`);
      check(`${key} no horizontal overflow`, !state.overflow);
      check(`${key} no localStorage`, !state.local);
      if (scheme === "dark") check(`${key} dark canvas`, state.bg === "rgb(16, 19, 23)", state.bg);
      if (scheme === "light") check(`${key} light canvas`, state.bg === "rgb(247, 249, 250)", state.bg);
      if (label.endsWith("summary")) check(`${key} four platforms`, state.platforms === 4, String(state.platforms));
    }
  }

  // Invite summary restore from tab-scoped sessionStorage.
  await cdp("Emulation.setDeviceMetricsOverride", { width: 800, height: 900, deviceScaleFactor: 1, mobile: false });
  await open(`${invite.invite_url}?step=summary`);
  await evaluate(`sessionStorage.setItem(${JSON.stringify(`matrix-invite-portal.summary.${inviteToken}`)}, JSON.stringify({
    token: ${JSON.stringify(inviteToken)}, username: "e2e-user", password: "e2e-password", saved_at: Date.now()
  }))`);
  await cdp("Page.reload");
  await sleep(400);
  const inviteRestore = JSON.parse(await evaluate(`JSON.stringify({
    username: (document.querySelector("[data-summary-field=username]") || {}).textContent,
    password: (document.querySelector("[data-summary-field=password]") || {}).textContent
  })`));
  check("invite summary restores credentials", inviteRestore.username === "e2e-user" && inviteRestore.password === "e2e-password", JSON.stringify(inviteRestore));

  // Reset summary restore including the saved session note.
  await open(`${reset.reset_url}?step=summary`);
  await evaluate(`sessionStorage.setItem(${JSON.stringify(`matrix-invite-portal.password-reset.${resetToken}`)}, JSON.stringify({
    token: ${JSON.stringify(resetToken)}, password: "e2e-new-password", saved_at: Date.now(), logout_devices: true
  }))`);
  await cdp("Page.reload");
  await sleep(400);
  const resetRestore = JSON.parse(await evaluate(`JSON.stringify({
    password: (document.querySelector("[data-summary-field=password]") || {}).textContent,
    sessions: (document.querySelector("[data-summary-field=sessions]") || {}).textContent
  })`));
  check("reset summary restores password", resetRestore.password === "e2e-new-password", JSON.stringify(resetRestore));
  check("reset summary restores session note", (resetRestore.sessions || "").includes("signed out"), JSON.stringify(resetRestore));

  // Reset intro redirects to its saved summary.
  await open(`${reset.reset_url}?step=form`);
  await cdp("Page.navigate", { url: reset.reset_url });
  await sleep(400);
  const redirected = await evaluate("location.pathname + location.search");
  check("reset intro restores saved summary", redirected.includes("?step=summary"), redirected);

  // Admin dashboard requires login and renders filters after cookie login.
  const login = await fetch(`${base}/admin/login`, {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded", "sec-fetch-site": "same-origin" },
    body: `token=${adminToken}`,
  });
  const cookie = (login.headers.get("set-cookie") || "").split(";")[0];
  await cdp("Network.enable");
  await cdp("Network.setCookie", { name: "portal_admin", value: cookie.split("=")[1] || "", url: base, path: "/admin" });
  await open(`${base}/admin`);
  const admin = JSON.parse(await evaluate(`JSON.stringify({
    filters: document.querySelectorAll(".filter-form").length,
    csv: document.querySelectorAll("a[href^='/admin/export/']").length,
    previews: document.querySelectorAll("a[href^='/admin/preview/']").length,
    overflow: document.documentElement.scrollWidth > innerWidth + 1
  })`));
  check("admin renders filters, exports, previews", admin.filters >= 2 && admin.csv >= 2 && admin.previews >= 2, JSON.stringify(admin));
  check("admin has no horizontal overflow", !admin.overflow);

  socket.close();
} finally {
  if (browser) browser.kill("SIGTERM");
  portal.kill("SIGTERM");
  await sleep(150);
  rmSync(tmp, { recursive: true, force: true });
}

if (failures.length > 0) {
  console.error(`\n${failures.length} browser check(s) failed`);
  process.exit(1);
}
console.log("\nbrowser e2e passed");
