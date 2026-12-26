// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// Two nodes send an event with the same request id, as nodes older than 1.0.12 do: each row opens its
// own event with its own captured request, and an old link by request id asks which one is meant.

import { expect, test, type APIRequestContext } from "@playwright/test";
import { API_TOKEN } from "../../playwright.config";
import { loginToken } from "./helpers";

/** Ingest one blocked request and its capture, both as `node`. */
async function ingestBlock(request: APIRequestContext, node: string, rid: string, clientIp: string, path: string): Promise<void> {
  const timestamp = new Date().toISOString();
  const headers = { authorization: `Bearer ${API_TOKEN}` };
  const log = await request.post(`/ingest/events?node=${node}`, {
    headers: { ...headers, "content-type": "application/x-ndjson" },
    data: [
      { message: "→ request", request_id: rid, method: "GET", path, client_ip: clientIp },
      { message: "request blocked", request_id: rid, rule_id: "sqli-union-select", score: 6, score_contributions: "[]" },
    ]
      .map((fields) => JSON.stringify({ timestamp, fields }))
      .join("\n"),
  });
  expect(log.ok()).toBeTruthy();
  const capture = await request.post(`/ingest/captures?node=${node}`, {
    headers,
    data: {
      request_id: rid,
      method: "GET",
      path,
      query: null,
      http_version: "HTTP/1.1",
      headers: [],
      cookies: [],
      body_b64: Buffer.from(`body of ${path}`).toString("base64"),
      body_size: 1,
      body_truncated: false,
      redacted: [],
    },
  });
  expect(capture.ok()).toBeTruthy();
}

test("events that share a request id open separately, and an old link asks which one", async ({ page, request }) => {
  const t = Date.now();
  const rid = `req-identity-${t}`;
  const clientIp = `10.${(t >> 16) & 255}.${(t >> 8) & 255}.${t & 255}`;
  await ingestBlock(request, "identity-1", rid, clientIp, "/on-identity-1");
  await ingestBlock(request, "identity-2", rid, clientIp, "/on-identity-2");
  await loginToken(page);

  const verdict = page.getByTestId("verdict");
  const rows = page.getByTestId("event-row");
  const expectEvent = async (node: string) => {
    await expect(page).toHaveURL(/\/events\/\d+$/);
    await expect(verdict.getByText(node, { exact: true })).toBeVisible();
    await expect(verdict.getByText(`/on-${node}`, { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Reveal captured request" }).click();
    await expect(page.getByTestId("capture-body")).toHaveText(`body of /on-${node}`);
  };

  for (const node of ["identity-1", "identity-2"]) {
    await page.getByRole("link", { name: "Events", exact: true }).click();
    await page.getByPlaceholder("client_ip").fill(clientIp);
    await page.getByRole("button", { name: "Search", exact: true }).click();
    await expect(rows).toHaveCount(2);
    await rows.filter({ hasText: `/on-${node}` }).click();
    await expectEvent(node);
  }

  await page.goto(`/events/${rid}`);
  await expect(page.getByText("Which event?")).toBeVisible();
  await expect(rows).toHaveCount(2);
  await rows.filter({ hasText: "/on-identity-1" }).click();
  await expectEvent("identity-1");
});

test("an old link opens the event when its request id has one", async ({ page, request }) => {
  const rid = `req-single-${Date.now()}`;
  await ingestBlock(request, "identity-1", rid, "203.0.113.9", "/single");
  await loginToken(page);
  await page.goto(`/events/${rid}`);
  await expect(page).toHaveURL(/\/events\/\d+$/);
  await expect(page.getByTestId("verdict").getByText(rid)).toBeVisible();
  // Back leaves the event: the old address must not send the reader forward again.
  await page.goBack();
  await expect(page.getByTestId("decision-volumes")).toBeVisible();
});

test("an old link opens the complete copy of an event delivered twice", async ({ page, request }) => {
  await loginToken(page);
  const ship = async (timestamp: string, lines: object[]) => {
    const res = await request.post("/ingest/events?node=identity-1", {
      headers: { authorization: `Bearer ${API_TOKEN}`, "content-type": "application/x-ndjson" },
      data: lines.map((fields) => JSON.stringify({ timestamp, fields })).join("\n"),
    });
    expect(res.ok()).toBeTruthy();
  };
  for (const completeFirst of [true, false]) {
    const rid = `req-copies-${completeFirst}-${Date.now()}`;
    const blocked = { message: "request blocked", request_id: rid, rule_id: "sqli-union-select", score: 6 };
    const whole = [{ message: "→ request", request_id: rid, method: "GET", path: "/complete", client_ip: "203.0.113.9" }, blocked];
    const timestamp = new Date().toISOString();
    // The second copy of the verdict no longer finds the request line: no method, path or client.
    for (const lines of completeFirst ? [whole, [blocked]] : [[blocked], whole]) await ship(timestamp, lines);
    await page.goto(`/events/${rid}`);
    await expect(page).toHaveURL(/\/events\/\d+$/);
    await expect(page.getByTestId("verdict").getByText("/complete", { exact: true })).toBeVisible();
  }
});

test("an event that does not exist says so", async ({ page }) => {
  await loginToken(page);
  for (const id of ["9000000000000", "req-no-such-request"]) {
    await page.goto(`/events/${id}`);
    await expect(page.getByText("No such event. It may be older than the retention period.")).toBeVisible();
  }
});
