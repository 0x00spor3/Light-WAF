// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// E3 — session mode (admin): every view renders, the Events drill-down reconstructs a verdict, and
// the signed audit chain verifies.

import { expect, test } from "@playwright/test";
import { loginAdmin } from "./helpers";

test.beforeEach(async ({ page }) => {
  await loginAdmin(page);
});

// (nav link text → the test id of a panel unique to that view).
const VIEWS: [string, string][] = [
  ["Events", "denied-requests"],
  ["Alerts", "fired-alerts"],
  ["Rules", "rule-editor"],
  ["Users", "users"],
  ["Tokens", "service-tokens"],
  ["Audit", "audit-log"],
  ["Compliance", "compliance-report"],
  ["Account", "change-password"],
];

test("every view renders from the nav", async ({ page }) => {
  // Overview is the landing view.
  await expect(page.getByTestId("decision-volumes")).toBeVisible();
  for (const [nav, panel] of VIEWS) {
    await page.getByRole("link", { name: nav, exact: true }).click();
    await expect(page.getByTestId(panel)).toBeVisible();
  }
});

test("the Events drill-down shows the verdict + score breakdown", async ({ page }) => {
  await page.getByRole("link", { name: "Events", exact: true }).click();
  await expect(page.getByTestId("denied-requests")).toBeVisible();

  const firstRow = page.getByTestId("event-row").first();
  await expect(firstRow).toBeVisible(); // seeded in global-setup
  await firstRow.click();

  await expect(page).toHaveURL(/\/events\/.+/);
  await expect(page.getByTestId("verdict")).toBeVisible();
  await expect(page.getByTestId("score-breakdown")).toBeVisible();
});

test("the audit chain verifies", async ({ page }) => {
  await page.getByRole("link", { name: "Audit", exact: true }).click();
  await page.getByRole("button", { name: "Verify chain" }).click();
  const verification = page.getByTestId("audit-verification");
  await expect(verification).toHaveAttribute("data-result", "ok");
  await expect(verification).toContainText("Chain verified");
});
