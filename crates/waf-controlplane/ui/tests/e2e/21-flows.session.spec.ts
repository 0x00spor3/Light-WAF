// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// E3 — session mode (admin): the key write flows through the UI — publish a rule, generate + verify a
// compliance report, and mint a service token.

import { expect, test } from "@playwright/test";
import { loginAdmin } from "./helpers";

test.beforeEach(async ({ page }) => {
  await loginAdmin(page);
});

test("publishing a rule creates a new current version", async ({ page }) => {
  await page.getByRole("link", { name: "Rules", exact: true }).click();
  await expect(page.getByTestId("rule-editor")).toBeVisible();

  const note = `e2e publish ${Date.now()}`;
  await page.getByTestId("rule-content").fill('SecRule ARGS "@rx (?i)e2eplaywright" "id:9700,phase:2,severity:CRITICAL,block"');
  await page.getByTestId("rule-note").fill(note);
  await page.getByRole("button", { name: "Publish & make current" }).click();

  // The Versions table now has this version, flagged current (not one left by an earlier run).
  const version = page.getByRole("row").filter({ hasText: note });
  await expect(version.getByText("current", { exact: true })).toBeVisible();
});

test("generating a compliance report + verifying its signature", async ({ page }) => {
  await page.getByRole("link", { name: "Compliance", exact: true }).click();
  await page.getByRole("button", { name: "Generate" }).click();

  await expect(page.getByTestId("compliance-access-control")).toBeVisible();
  const chain = page.getByTestId("compliance-chain");
  await expect(chain).toHaveAttribute("data-result", "ok");
  await expect(chain).toContainText("Audit chain verified");

  await page.getByRole("button", { name: "Verify signature" }).click();
  await expect(page.getByText("Bundle signature verified")).toBeVisible();
});

test("creating a service token reveals the secret once", async ({ page }) => {
  await page.getByRole("link", { name: "Tokens", exact: true }).click();
  await page.getByTestId("token-name").fill(`e2e-tok-${Date.now()}`);
  await page.getByRole("button", { name: "Create token" }).click();

  const reveal = page.getByTestId("token-reveal");
  await expect(reveal).toBeVisible();
  await expect(reveal.getByTestId("token-secret")).not.toBeEmpty();
});

test("a list that cannot be read again stays, and says that it is old", async ({ page }) => {
  await page.getByRole("link", { name: "Users", exact: true }).click();
  const panel = page.getByTestId("users");
  const alice = panel.getByRole("row").filter({ hasText: "alice" });
  await expect(alice).toContainText("active");

  // The change is saved, but the list that follows cannot be loaded.
  await page.route("**/api/users", (route) => route.fulfill({ status: 500, body: "pool timed out" }));
  await page.route("**/api/users/*", (route) => route.fulfill({ status: 200, body: "ok" }));
  await alice.getByRole("button", { name: "Disable" }).click();
  await expect(panel.getByTestId("stale-bar")).toContainText("Not updated since");
  await expect(alice).toBeVisible();

  await page.unrouteAll();
  await panel.getByRole("button", { name: "Retry now" }).click();
  await expect(panel.getByTestId("stale-bar")).toHaveCount(0);
});
