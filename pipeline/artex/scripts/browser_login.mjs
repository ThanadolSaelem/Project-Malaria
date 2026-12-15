#!/usr/bin/env node
/**
 * Malaria Quick Scan — Headless Chromium Multi-Step Browser LoginSequence Replay
 * Drives Playwright through complex SPA / SSO login flows and outputs captured
 * Cookie header + localStorage/sessionStorage JWT tokens as a single JSON line.
 */
import { createRequire } from "module";

const require = createRequire(import.meta.url);
let playwright;
try {
  playwright = require("/usr/local/lib/node_modules/playwright");
} catch {
  playwright = require("playwright");
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8").trim();
}

async function main() {
  const raw = await readStdin();
  if (!raw) throw new Error("empty login sequence config on stdin");
  const cfg = JSON.parse(raw);

  const baseURL = String(cfg.base_url || "").replace(/\/+$/, "");
  const startURL = cfg.login_url
    ? cfg.login_url.startsWith("http")
      ? cfg.login_url
      : `${baseURL}${cfg.login_url.startsWith("/") ? "" : "/"}${cfg.login_url}`
    : `${baseURL}/`;
  const timeoutMs = Number(cfg.timeout_ms) > 0 ? Number(cfg.timeout_ms) : 25000;
  const steps = Array.isArray(cfg.steps) ? cfg.steps : [];

  const launchOpts = {
    headless: true,
    args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"],
  };
  const proxyURL = String(cfg.proxy_url || process.env.HTTPS_PROXY || process.env.HTTP_PROXY || "").trim();
  if (proxyURL) {
    launchOpts.proxy = { server: proxyURL };
  }
  const browser = await playwright.chromium.launch(launchOpts);

  try {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();
    page.setDefaultTimeout(Math.min(timeoutMs, 15000));

    await page.goto(startURL, { waitUntil: "domcontentloaded", timeout: timeoutMs });

    // If no explicit steps array was given, try standard username/password form fill.
    if (steps.length === 0 && (cfg.username || cfg.email) && cfg.password) {
      const userVal = String(cfg.username || cfg.email);
      const passVal = String(cfg.password);
      const userSel =
        cfg.username_selector ||
        'input[type="email"], input[name*="user" i], input[name*="email" i], input[id*="user" i], input[id*="email" i], input[type="text"]';
      const passSel = cfg.password_selector || 'input[type="password"]';
      const submitSel =
        cfg.submit_selector ||
        'button[type="submit"], input[type="submit"], button:has-text("Sign in"), button:has-text("Log in"), button:has-text("Login")';

      await page.locator(userSel).first().fill(userVal);
      await page.locator(passSel).first().fill(passVal);
      await page.locator(submitSel).first().click();
      await page.waitForLoadState("networkidle", { timeout: 8000 }).catch(() => {});
    } else {
      for (const step of steps) {
        const action = String(step.action || "").toLowerCase().trim();
        const selector = step.selector ? String(step.selector) : "";
        const value = step.value !== undefined && step.value !== null ? String(step.value) : "";
        if (action === "goto") {
          const target = value.startsWith("http")
            ? value
            : `${baseURL}${value.startsWith("/") ? "" : "/"}${value}`;
          await page.goto(target, { waitUntil: "domcontentloaded", timeout: timeoutMs });
        } else if (action === "fill" && selector) {
          await page.locator(selector).first().fill(value);
        } else if (action === "click" && selector) {
          await page.locator(selector).first().click();
        } else if (action === "press" && selector) {
          await page.locator(selector).first().press(value || "Enter");
        } else if (action === "wait_for" && selector) {
          await page.locator(selector).first().waitFor({ state: "visible", timeout: 10000 });
        } else if (action === "wait_ms") {
          await page.waitForTimeout(Math.min(Number(value) || 1000, 8000));
        }
      }
      await page.waitForLoadState("networkidle", { timeout: 6000 }).catch(() => {});
    }

    const cookies = await context.cookies();
    const cookieHeader = cookies
      .filter((c) => c.name && c.value)
      .map((c) => `${c.name}=${c.value}`)
      .join("; ");

    // Inspect localStorage & sessionStorage for JWT / bearer tokens.
    const tokenKey = cfg.token_storage_key ? String(cfg.token_storage_key) : "";
    const storageToken = await page.evaluate((preferredKey) => {
      const stores = [window.localStorage, window.sessionStorage];
      const candidateKeys = preferredKey
        ? [preferredKey]
        : ["access_token", "token", "jwt", "auth_token", "id_token", "authToken", "accessToken"];
      for (const st of stores) {
        try {
          for (const k of candidateKeys) {
            const v = st.getItem(k);
            if (v && v.length > 10) return { key: k, value: v };
          }
          for (let i = 0; i < st.length; i++) {
            const k = st.key(i);
            const v = st.getItem(k);
            if (v && /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(v.trim())) {
              return { key: k, value: v.trim() };
            }
          }
        } catch {}
      }
      return null;
    }, tokenKey);

    const headers = {};
    if (cookieHeader) headers["Cookie"] = cookieHeader;
    if (storageToken && storageToken.value) {
      const hdrName = cfg.token_header || "Authorization";
      const prefix = cfg.token_prefix !== undefined ? String(cfg.token_prefix) : hdrName.toLowerCase() === "authorization" ? "Bearer " : "";
      headers[hdrName] = `${prefix}${storageToken.value}`;
    }

    const out = {
      ok: Object.keys(headers).length > 0,
      final_url: page.url(),
      cookie_count: cookies.length,
      token_source: storageToken ? storageToken.key : "",
      headers,
    };
    process.stdout.write(JSON.stringify(out) + "\n");
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  process.stdout.write(JSON.stringify({ ok: false, error: String(err?.message || err) }) + "\n");
  process.exit(1);
});
