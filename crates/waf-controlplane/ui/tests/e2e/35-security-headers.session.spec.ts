// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// The dashboard shows text written by attackers. The control plane sends a policy that lets the page run
// its own files only; here every view is opened under it, to prove that it does not break them.

import { expect, test } from "@playwright/test";
import { loginAdmin } from "./helpers";

test("every view works under the content security policy", async ({ page }) => {
  const violations: string[] = [];
  await page.exposeFunction("reportViolation", (v: string) => violations.push(v));
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) =>
      (window as unknown as { reportViolation(v: string): void }).reportViolation(`${e.violatedDirective}: ${e.blockedURI}`),
    );
  });

  const shell = await page.goto("/");
  expect(shell?.headers()["content-security-policy"]).toContain("script-src 'self'");
  await loginAdmin(page);
  await expect(page.locator(".recharts-surface").first(), "the charts draw").toBeVisible();
  for (const name of ["Events", "Alerts", "API Inventory", "Rules", "Users", "Tokens", "Audit", "Compliance", "Account"]) {
    await page.getByRole("link", { name, exact: true }).click();
    await expect(page.locator(".panel").first()).toBeVisible();
  }
  await page.getByRole("link", { name: "Compliance", exact: true }).click();
  await page.getByRole("button", { name: "Generate" }).click();
  await expect(page.getByRole("button", { name: "Verify signature" })).toBeVisible();

  await page.goto(`/events/${process.env.E2E_CAPTURE_RID}`);
  await page.getByRole("button", { name: "Reveal captured request" }).click();
  await expect(page.getByTestId("capture-body")).toBeVisible();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download" }).click();
  await download;

  // The listener works: an inline script is refused, and reported.
  await page.evaluate(() => {
    const s = document.createElement("script");
    s.textContent = "window.injected = true";
    document.body.append(s);
  });
  await expect.poll(() => violations).toEqual([expect.stringContaining("inline")]);
  expect(await page.evaluate(() => "injected" in window)).toBe(false);
});
