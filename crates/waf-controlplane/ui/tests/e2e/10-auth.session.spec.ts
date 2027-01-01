// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// E2 — session mode (governance ON): username/password login rejects bad creds, admits the admin
// (with the right role + admin nav), and logs out. No SSO button when OIDC is not configured.

import { expect, test } from "@playwright/test";
import { ADMIN_PW, ADMIN_USER } from "../../playwright.config";
import { loginAdmin } from "./helpers";

test("rejects a wrong password, admits the admin, then logs out", async ({ page }) => {
  await page.goto("/");
  const user = page.getByTestId("login-username");
  await expect(user).toBeVisible();

  // Wrong password → error, still on the login form.
  await user.fill(ADMIN_USER);
  await page.getByTestId("login-password").fill("wrong-password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText("Invalid credentials.")).toBeVisible();

  // Correct password → dashboard, whoami shows the admin role, admin nav present.
  await page.getByTestId("login-password").fill(ADMIN_PW);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("link", { name: "Overview" })).toBeVisible();
  await expect(page.getByTestId("whoami")).toContainText(ADMIN_USER);
  await expect(page.getByTestId("whoami-role")).toHaveText("admin");
  await expect(page.getByRole("link", { name: "Users", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Compliance" })).toBeVisible();

  // Logout → back to the login form.
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByTestId("login-username")).toBeVisible();
});

test("no SSO button when OIDC is not configured", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByTestId("login-username")).toBeVisible();
  await expect(page.getByRole("link", { name: "Sign in with SSO" })).toHaveCount(0);
});

test("a session that ended says so, and signing in returns to the same page", async ({ page }) => {
  await loginAdmin(page);
  await page.context().clearCookies();
  await page.getByRole("link", { name: "Alerts", exact: true }).click();
  const bar = page.getByTestId("connection-bar");
  await expect(bar).toContainText("You are signed out");
  await expect(page.getByTestId("live-indicator")).toHaveCount(0);

  await bar.getByRole("button", { name: "Sign in again" }).click();
  await page.getByTestId("login-username").fill(ADMIN_USER);
  await page.getByTestId("login-password").fill(ADMIN_PW);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(/\/alerts$/);
  await expect(page.getByTestId("live-indicator")).toBeVisible();
  await expect(bar).toHaveCount(0);
});

test("signing in again keeps a session opened meanwhile in another tab", async ({ page, context }) => {
  await loginAdmin(page);
  await context.clearCookies();
  await page.getByRole("link", { name: "Account", exact: true }).click(); // a page that does not poll
  const bar = page.getByTestId("connection-bar");
  await expect(bar).toContainText("You are signed out");

  const other = await context.newPage();
  await loginAdmin(other);
  await bar.getByRole("button", { name: "Sign in again" }).click();
  await expect(bar).toHaveCount(0);
  await expect(page.getByText("this session")).toBeVisible();
  await expect(page).toHaveURL(/\/account$/);
  expect((await other.request.get("/api/me")).status(), "the other tab is still signed in").toBe(200);
});

test("a sign-out that failed says so, and can be tried again", async ({ page }) => {
  await loginAdmin(page);
  await page.route("**/api/logout", (route) => route.abort("connectionrefused"));
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByTestId("sign-out-failed")).toContainText("you may still be signed in");
  await expect(page.getByTestId("login-username")).toHaveCount(0);
  expect((await page.request.get("/api/me")).status(), "it is true").toBe(200);

  await page.unroute("**/api/logout");
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByTestId("login-username")).toBeVisible();
  await page.reload();
  await expect(page.getByTestId("login-username")).toBeVisible();
});
