// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// Node convergence: a node whose agent stopped must not look like one with nothing new to say.

import { type APIRequestContext, expect, test } from "@playwright/test";
import { API_TOKEN } from "../../playwright.config";
import { loginToken } from "./helpers";

async function report(request: APIRequestContext, node: string, body: object) {
  const res = await request.post("/api/rules/status", {
    headers: { authorization: `Bearer ${API_TOKEN}` },
    data: { node, version: 1, status: "applied", ...body },
  });
  expect(res.ok()).toBe(true);
}

test("the whole reason of a rejection can be read", async ({ page, request }) => {
  const node = `rejecting-${Date.now()}`;
  const detail = `v2: ${"line 1: unknown directive; ".repeat(12)}the end`;
  await report(request, node, { status: "rejected", detail, poll_interval_seconds: 3600 });
  await loginToken(page);
  await page.getByRole("link", { name: "Rules", exact: true }).click();
  const table = page.locator(".table-wrap").filter({ hasText: node });
  await expect(table).toContainText("the end");
  expect(await table.evaluate((el) => el.scrollWidth - el.clientWidth), "nothing is cut off").toBe(0);
});

test("a node whose agent stopped reporting is shown as silent", async ({ page, request }) => {
  const uniq = Date.now();
  await report(request, `alive-${uniq}`, { poll_interval_seconds: 3600 });
  await report(request, `stopped-${uniq}`, { poll_interval_seconds: 1 });
  await report(request, `old-agent-${uniq}`, {}); // no interval: it reports only changes, so silence says nothing
  await loginToken(page);
  await page.getByRole("link", { name: "Rules", exact: true }).click();
  const row = (name: string) => page.getByRole("row").filter({ hasText: `${name}-${uniq}` });
  await expect(row("alive")).toContainText("applied");

  // Four missed reports, one second apart, then the next refresh of the page: nobody reloads it.
  await expect(row("stopped")).toContainText("agent silent", { timeout: 20_000 });
  await expect(row("stopped")).toContainText("Last one: applied");
  for (const name of ["alive", "old-agent"]) {
    await expect(row(name)).toContainText("applied");
    await expect(row(name)).not.toContainText("agent silent");
  }
});
