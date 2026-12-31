// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// The dashboard says when it does not know (docs/redesign/UX.md 7.1): control plane stopped, one request
// failing, a request that never answers, and an answer that comes too late.

import { type ChildProcess, spawn } from "node:child_process";
import { type APIRequestContext, expect, type Page, test } from "@playwright/test";
import { API_TOKEN, CONTROL_PLANE_BIN } from "../../playwright.config";
import { loginToken } from "./helpers";
import { DatabaseProxy, HangingProxy } from "./proxies";

const OWN = "http://127.0.0.1:9703";
/** The Overview refreshes every 15 s; criterion 1 allows two intervals. */
const OVERVIEW_POLL_MS = 15_000;

/** The control plane of this file: the specs around it need theirs to stay up. */
class OwnControlPlane {
  private child: ChildProcess | null = null;

  async start(env: Record<string, string> = {}): Promise<void> {
    this.child = spawn(CONTROL_PLANE_BIN, ["tests/e2e/outage.toml"], {
      env: { ...process.env, WAF_CP_API_TOKEN: API_TOKEN, ...env },
      stdio: "ignore",
    });
    await expect
      .poll(() => fetch(`${OWN}/healthz`).then((r) => r.ok, () => false), { timeout: 60_000 })
      .toBe(true);
  }

  async stop(): Promise<void> {
    const child = this.child;
    this.child = null;
    if (!child || child.exitCode !== null) return;
    const gone = new Promise((resolve) => child.once("exit", resolve));
    child.kill("SIGKILL");
    await gone;
  }
}

async function ingest(request: APIRequestContext, clientIp: string): Promise<void> {
  const timestamp = new Date().toISOString();
  const request_id = `honest-${clientIp}-${Date.now()}`;
  const lines = [
    { message: "→ request", request_id, method: "GET", path: "/honest", client_ip: clientIp },
    { message: "request blocked", request_id, rule_id: "honest-probe", score: 6, score_contributions: "[]" },
  ];
  const res = await request.post("/ingest/events?node=honest-e2e", {
    headers: { "content-type": "application/x-ndjson", authorization: `Bearer ${API_TOKEN}` },
    data: lines.map((fields) => JSON.stringify({ timestamp, fields })).join("\n"),
  });
  expect(await res.text()).toBe("stored 1");
}

/** An address of the benchmark range (198.18.0.0/15), different at every call. */
const freshIp = () => `198.18.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;

/** The four panels of the Overview have loaded. */
async function overviewLoaded(page: Page): Promise<void> {
  await expect(page.locator(".panel")).toHaveCount(4);
  await expect(page.locator(".panel .spinner")).toHaveCount(0);
}

const latencyPanel = (page: Page) => page.locator(".panel").filter({ hasText: "Latency by node" });
const connectionBar = (page: Page) => page.getByTestId("connection-bar");
const staleBars = (page: Page) => page.getByTestId("stale-bar");

test.describe("control plane stopped", () => {
  const own = new OwnControlPlane();
  test.use({ baseURL: OWN });
  test.beforeEach(() => own.start());
  test.afterEach(() => own.stop());

  test("nothing says live, and one bar shows the time of the last success", async ({ page }) => {
    test.setTimeout(90_000);
    await loginToken(page);
    await overviewLoaded(page);
    // Give the "last success" some age, so that it cannot be mistaken for the time of the failure.
    await page.waitForTimeout(3000);
    const stoppedAt = Date.now();
    await own.stop();

    await expect(connectionBar(page)).toContainText("Control plane unreachable since", { timeout: 2 * OVERVIEW_POLL_MS });
    await expect(connectionBar(page)).toContainText("Your WAF nodes keep working without it.");
    const since = Date.parse((await connectionBar(page).locator("time").getAttribute("datetime")) ?? "");
    expect(since).toBeLessThanOrEqual(stoppedAt);
    expect(since).toBeGreaterThan(stoppedAt - OVERVIEW_POLL_MS - 2000);
    await expect(page.getByTestId("live-indicator")).toHaveCount(0);
    await expect(staleBars(page), "the bar on top replaces those of the panels").toHaveCount(0);

    // Pages opened during the outage: they have nothing to show, and do not show a zero instead.
    await page.getByRole("link", { name: "API Inventory" }).click();
    await expect(page.getByTestId("error-state")).toContainText("did not answer");
    await expect(page.getByTestId("inventory-totals")).toContainText("—");
    await expect(page.getByTestId("inventory-totals")).not.toContainText("0");
    await expect(connectionBar(page)).toBeVisible();
  });

  test("a live page notices at once, and catches up when the control plane is back", async ({ page, playwright }) => {
    test.setTimeout(90_000);
    await loginToken(page);
    await page.getByRole("link", { name: "Events", exact: true }).click();
    await expect(page.getByTestId("live-indicator")).toBeVisible();
    await own.stop();
    // Well before the 20 s refresh: the live stream broke.
    await expect(connectionBar(page)).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId("live-indicator")).toHaveCount(0);
    const row = page.getByTestId("event-row").first();
    await expect(row, "the rows stay").toBeVisible();
    await expect(row.locator(".badge"), "without the colour of their status").toHaveCSS("filter", "grayscale(1)");

    // An event that arrives meanwhile, through another control plane on the same database.
    const other = await playwright.request.newContext({ baseURL: "http://127.0.0.1:9701" });
    const missed = freshIp();
    await ingest(other, missed);
    await other.dispose();
    await own.start();
    await expect(connectionBar(page)).toHaveCount(0, { timeout: 10_000 });
    await expect(page.getByText(missed)).toBeVisible();
    await expect(page.getByTestId("live-indicator")).toBeVisible({ timeout: 20_000 });
  });
});

test.describe("database down", () => {
  const own = new OwnControlPlane();
  const database = new DatabaseProxy();
  test.use({ baseURL: OWN });
  test.beforeEach(async () => {
    await database.start();
    await own.start({ WAF_CP_DATABASE_URL: database.url });
  });
  test.afterEach(async () => {
    await own.stop();
    await database.stop();
  });

  test("the panels report the error of the control plane, which is not called unreachable", async ({ page }) => {
    test.setTimeout(90_000);
    await loginToken(page);
    await overviewLoaded(page);
    await database.stop();
    // The next refresh, and the control plane's own patience with the database (5 s).
    const failed = staleBars(page).filter({ hasText: "HTTP 500" });
    await expect(failed).toHaveCount(4, { timeout: OVERVIEW_POLL_MS + 10_000 });
    await expect(connectionBar(page)).toHaveCount(0);

    await database.start();
    await expect(staleBars(page)).toHaveCount(0, { timeout: OVERVIEW_POLL_MS + 10_000 });
  });
});

test.describe("requests that hang", () => {
  const FRONT_PORT = 9704;
  let front: HangingProxy;
  test.use({ baseURL: `http://127.0.0.1:${FRONT_PORT}` });
  test.beforeEach(async () => {
    front = new HangingProxy("http://127.0.0.1:9701");
    await front.start(FRONT_PORT);
  });
  test.afterEach(() => front.stop());

  test("those no longer wanted do not use up the browser's connections", async ({ page }) => {
    await loginToken(page);
    await overviewLoaded(page);
    front.hang = /\/api\/(?!version)/;
    // Each page leaves its requests behind: more than the six connections a browser has. Every URL is
    // another one, because the browser itself queues requests for the same URL.
    for (const range of ["1h", "24h", "7d"]) {
      await page.getByRole("button", { name: range, exact: true }).click();
    }
    for (const name of ["Events", "Alerts", "API Inventory", "Rules"]) {
      await page.getByRole("link", { name, exact: true }).click();
      await expect(page.locator(".spinner").first()).toBeVisible();
    }

    // The check of the connection still gets through (a tab that is shown again checks at once).
    const check = page.waitForResponse("**/api/version", { timeout: 5000 });
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    expect((await check).ok()).toBe(true);
    await expect(connectionBar(page)).toHaveCount(0);
  });
});

test("a heavy inventory may take longer than other pages", async ({ page }) => {
  await page.clock.install();
  await loginToken(page);
  let release = () => {};
  const released = new Promise<void>((resolve) => (release = resolve));
  await page.route("**/api/inventory", async (route) => {
    await released;
    await route.fulfill({ json: [] }).catch(() => {}); // given up by the page
  });
  await page.getByRole("link", { name: "API Inventory" }).click();
  await expect(page.getByTestId("api-attack-surface")).toContainText("Loading");
  await page.clock.runFor(60_000);
  await expect(page.getByTestId("error-state")).toHaveCount(0);
  release();
  await expect(page.getByTestId("api-attack-surface")).toContainText("No API endpoints");
});

test("one failing request marks its own panel only, and can be retried", async ({ page }) => {
  await page.clock.install();
  await loginToken(page);
  await overviewLoaded(page);
  await page.route("**/api/latency", (route) => route.fulfill({ status: 500, body: "pool timed out" }));
  await page.clock.runFor(OVERVIEW_POLL_MS + 1000);

  const bar = latencyPanel(page).getByTestId("stale-bar");
  await expect(bar).toContainText("Not updated since");
  await expect(bar).toContainText("HTTP 500");
  await expect(bar).toContainText(/Retrying in \d+ s/);
  await expect(staleBars(page), "the other panels are up to date").toHaveCount(1);
  await expect(connectionBar(page)).toHaveCount(0);

  await page.unroute("**/api/latency");
  await bar.getByRole("button", { name: "Retry now" }).click();
  await expect(staleBars(page)).toHaveCount(0);
});

test("a request that never answers makes its panel stale", async ({ page }) => {
  await page.clock.install();
  await loginToken(page);
  await overviewLoaded(page);
  await page.route("**/api/latency", () => {}); // accepted, never answered
  // Two intervals and a bit, in steps: the other panels need real time to get their answers.
  for (let i = 0; i < 4; i++) {
    await page.clock.runFor(8000);
    await page.waitForTimeout(300);
  }
  const bar = latencyPanel(page).getByTestId("stale-bar");
  await expect(bar).toContainText("Not updated since");
  await expect(bar).toContainText("No answer yet");
  await expect(staleBars(page)).toHaveCount(1);
  // After 30 s the page gives up, and says when it tries again.
  await page.clock.runFor(15_000);
  await expect(bar).toContainText("did not answer");
  await expect(bar).toContainText(/Retrying in \d+ s/);
});

test("a late answer to the old filter does not replace the rows of the new one", async ({ page, request }) => {
  const [wanted, other] = [freshIp(), freshIp()];
  await ingest(request, wanted);
  await loginToken(page);
  await page.getByRole("link", { name: "Events", exact: true }).click();
  await expect(page.getByText(wanted)).toBeVisible();
  await expect(page.getByTestId("live-indicator")).toBeVisible();

  // Hold the refresh that a new event causes, while the filter is still empty.
  let release = () => {};
  const released = new Promise<void>((resolve) => (release = resolve));
  const held = page.waitForRequest(/\/api\/events\?limit=100$/);
  await page.route(/\/api\/events\?limit=100$/, async (route) => {
    await released;
    await route.continue();
  });
  await ingest(request, other);
  const oldRequest = await held;

  await page.getByPlaceholder("client_ip").fill(wanted);
  await page.getByRole("button", { name: "Search" }).click();
  await expect(page.getByTestId("event-row")).toHaveCount(1);
  release();
  await (await oldRequest.response())?.finished();
  await page.waitForTimeout(500);
  await expect(page.getByTestId("event-row")).toHaveCount(1);
  await expect(page.getByText(other)).toHaveCount(0);
});
