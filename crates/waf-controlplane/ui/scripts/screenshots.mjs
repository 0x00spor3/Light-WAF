// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// `npm run screenshots`: save every page at 1440 and 390 px, in four states, to
// screenshots/<label>/<state>/<page>-<width>.png (git-ignored).
// See crates/waf-controlplane/README.md, "Screenshots".
//
// Two runs over the same UI give identical files, so any difference comes from the UI. The demo data is
// deterministic, but its timestamps follow the real clock, and session ids and signatures are random:
// the API responses are rewritten on their way to the page to pin those to fixed values, and the
// browser clock, time zone and locale are fixed too. Nothing else in the responses is touched.

import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { chromium } from "@playwright/test";
import { CAPTURED_REQUEST_ID, NODES } from "./demo/data.mjs";
import { startDemo } from "./demo/env.mjs";

const OUT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../screenshots");
const VIEWPORTS = [
  { width: 1440, height: 900 },
  { width: 390, height: 844 },
];
const HOUR = 60 * 60 * 1000;
/** What the end of the demo data is displayed as. On a 5-minute boundary, like the real one. */
const FIXED_NOW = Date.parse("2026-01-15T12:00:00Z");
const RANDOM_FIELDS = new Set(["signature", "content_hash", "hash", "prev_hash"]);
const ISO_TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d/;

const LISTS = [
  ["overview", "/"],
  ["events", "/events"],
  ["alerts", "/alerts"],
  ["inventory", "/inventory"],
  ["rules", "/rules"],
  ["users", "/users"],
  ["tokens", "/tokens"],
  ["audit", "/audit"],
  ["compliance", "/compliance"],
  ["account", "/account"],
];
const DETAILS = [
  ["event-detail", `/events/${CAPTURED_REQUEST_ID}`],
  ["alert-detail", "/alerts/1"],
];
/** Extra shots of a page after pressing a button. */
const AFTER_CLICK = [
  ["event-detail-capture", `/events/${CAPTURED_REQUEST_ID}`, "Reveal captured request"],
  ["compliance-report", "/compliance", "Generate"],
];

const STATES = ["data", "node-down", "api-down", "empty"];
const { values: opts } = parseArgs({
  options: {
    label: { type: "string", default: "latest" },
    state: { type: "string", multiple: true, default: STATES },
    port: { type: "string", default: "9610" },
  },
});
if (!/^\w[\w.-]*$/.test(opts.label)) throw new Error("--label must be a plain folder name");
for (const s of opts.state) if (!STATES.includes(s)) throw new Error(`--state must be one of ${STATES.join(", ")}`);

const problems = [];
let saved = 0;

/** A browser page on the demo, with pinned time and random values, and `settle()` to wait for its data. */
async function openPage(browser, demo, viewport, { cookie, tokenMode = false, expectErrors = false } = {}) {
  const context = await browser.newContext({ viewport, locale: "en-US", timezoneId: "UTC", reducedMotion: "reduce" });
  if (cookie) {
    const [name, value] = cookie.split("=");
    await context.addCookies([{ name, value, url: demo.url }]);
  }
  const page = await context.newPage();
  await page.clock.setFixedTime(FIXED_NOW);
  page.on("pageerror", (e) => problems.push(`${page.url()}: ${e.message}`));

  // Seeded times keep their distance from "now". Anything newer was created by this run: it moves to
  // the nearest whole hour ("now" for a sign-in, 12 h later for its expiry).
  const anchor = demo.anchor ?? Date.now();
  const pin = (t) => FIXED_NOW + (t < anchor ? t - anchor : Math.round((t - anchor) / HOUR) * HOUR);
  const pinValue = (key, value) => {
    if (typeof value !== "string") return value;
    if (ISO_TIME.test(value)) return new Date(pin(Date.parse(value))).toISOString();
    if (RANDOM_FIELDS.has(key) || (key === "id" && /^[0-9a-f]{32,}$/.test(value))) return "0123456789abcdef".repeat(4);
    return value;
  };

  let pending = 0;
  await page.route(/\/api\/(?!stream$)/, async (route) => {
    pending += 1;
    try {
      const url = new URL(route.request().url());
      if (tokenMode && url.pathname === "/api/auth/config") return await route.fulfill({ json: { governance: false, oidc: false } });
      // The page asks for periods on its own clock: translate them back to the real one.
      for (const [k, v] of url.searchParams) {
        if (ISO_TIME.test(v)) url.searchParams.set(k, new Date(Date.parse(v) - FIXED_NOW + anchor).toISOString());
      }
      let response;
      try {
        response = await route.fetch({ url: url.href });
      } catch {
        return await route.abort("connectionrefused");
      }
      if (cookie && !expectErrors && !response.ok()) problems.push(`${url.pathname}: HTTP ${response.status()}`);
      if (!response.headers()["content-type"]?.includes("application/json")) return await route.fulfill({ response });
      return await route.fulfill({ response, body: JSON.stringify(await response.json(), pinValue) });
    } finally {
      pending -= 1;
    }
  });

  const settle = async () => {
    // Not `networkidle`: the live stream is a request that never ends.
    for (let quiet = 0; quiet < 4; ) {
      await page.waitForTimeout(100);
      quiet = pending === 0 ? quiet + 1 : 0;
    }
    await page.evaluate(async () => {
      await document.fonts.ready;
      // Paint everything again in its final position: a layer (the sticky top bar) keeps the glyphs it
      // drew while the page was still loading, at another sub-pixel offset.
      document.body.style.display = "none";
      void document.body.offsetHeight;
      document.body.style.display = "";
    });
  };
  return { page, context, settle, width: viewport.width };
}

async function shoot({ page, settle, width }, state, name) {
  await settle();
  // The first frames after a load can still differ by a repaint: keep the first two equal shots.
  const take = () => page.screenshot({ fullPage: true, animations: "disabled" });
  let shot = await take();
  for (let i = 0; ; i++) {
    const next = await take();
    if (next.equals(shot)) break;
    if (i === 9) throw new Error(`${state}/${name}-${width} never stops changing`);
    shot = next;
  }
  writeFileSync(path.join(OUT_DIR, opts.label, state, `${name}-${width}.png`), shot);
  saved += 1;
}

async function shootAll(browser, demo, state, cookie, pages, clicks = []) {
  const views = await Promise.all(VIEWPORTS.map((viewport) => openPage(browser, demo, viewport, { cookie })));
  await Promise.all(
    views.map(async (view) => {
      for (const [name, url] of pages) {
        await view.page.goto(demo.url + url);
        await shoot(view, state, name);
      }
    }),
  );
  // One at a time: these write to the audit log, whose records the compliance report counts.
  for (const view of views) {
    for (const [name, url, button] of clicks) {
      await view.page.goto(demo.url + url);
      await view.page.getByRole("button", { name: button, exact: true }).click();
      await shoot(view, state, name);
    }
    await view.context.close();
  }
}

const CAPTURE = {
  async data(browser, demo) {
    for (const viewport of VIEWPORTS) {
      for (const tokenMode of [false, true]) {
        const view = await openPage(browser, demo, viewport, { tokenMode });
        await view.page.goto(demo.url);
        await shoot(view, "data", tokenMode ? "login-token" : "login");
        await view.context.close();
      }
    }
    await shootAll(browser, demo, "data", await demo.login("admin"), [...LISTS, ...DETAILS], AFTER_CLICK);
  },

  async "node-down"(browser, demo) {
    await demo.node(NODES[1]).stop();
    // The Rules page calls an agent silent after four missed reports: a shot before that is luck.
    await demo.waitForAgents("the stopped agent to be silent", (n) => n.silent, [NODES[1]]);
    // Only these two pages show anything about nodes.
    await shootAll(browser, demo, "node-down", await demo.login("admin"), [["overview", "/"], ["rules", "/rules"]]);
    await demo.node(NODES[1]).start();
  },

  async "api-down"(browser, demo) {
    const cookie = await demo.login("admin");
    const views = [];
    for (const viewport of VIEWPORTS) {
      const view = await openPage(browser, demo, viewport, { cookie, expectErrors: true });
      await view.page.goto(demo.url);
      await view.settle();
      views.push(view);
    }
    // The Overview as an operator would find it: open since before the failure, after a failed refresh.
    const refreshFailed = views.map((v) =>
      v.page.waitForEvent("requestfailed", { predicate: (r) => r.url().includes("/api/decisions/volume"), timeout: 45_000 }),
    );
    await demo.stopControlPlane();
    await Promise.all(refreshFailed);
    await Promise.all(
      views.map(async (view) => {
        await shoot(view, "api-down", "overview");
        for (const [name, url] of [...LISTS.slice(1), ...DETAILS]) {
          // The control plane also serves the UI, so this can only be in-app navigation.
          await view.page.evaluate((to) => {
            history.pushState({}, "", to);
            dispatchEvent(new PopStateEvent("popstate"));
          }, url);
          await shoot(view, "api-down", name);
        }
        await view.context.close();
      }),
    );
    await demo.startControlPlane();
  },

  async empty(browser, demo) {
    await demo.empty();
    await shootAll(browser, demo, "empty", await demo.login("admin"), LISTS);
  },
};

const demo = await startDemo({ port: Number(opts.port), live: false });
let browser;
try {
  // Software rendering, whole-pixel glyphs: the same page always gives the same pixels.
  browser = await chromium.launch({
    args: ["--disable-gpu", "--disable-lcd-text", "--disable-partial-raster", "--font-render-hinting=none"],
  });
  for (const state of STATES.filter((s) => opts.state.includes(s))) {
    const dir = path.join(OUT_DIR, opts.label, state);
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    await CAPTURE[state](browser, demo);
    console.log(`${state}: done`);
  }
} finally {
  await browser?.close();
  await demo.stop();
}

console.log(`${saved} screenshots in ${path.join(OUT_DIR, opts.label)}`);
if (problems.length > 0) {
  console.error(`Pages with errors:\n  ${[...new Set(problems)].join("\n  ")}`);
  process.exit(1);
}
