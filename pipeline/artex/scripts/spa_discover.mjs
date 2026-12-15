#!/usr/bin/env node
/**
 * Malaria Quick Scan — Headless Chromium SPA Route, Form & XHR/Fetch API Discovery
 * Renders modern SPAs (Angular / React / Vue / Next.js) via Playwright, intercepts
 * same-origin XHR/Fetch API calls, extracts rendered DOM links/forms/hash-routes,
 * and emits a single compact JSON summary to stdout.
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
  if (!raw) throw new Error("empty spa_discover config on stdin");
  const cfg = JSON.parse(raw);

  const baseURL = String(cfg.base_url || "").replace(/\/+$/, "");
  if (!baseURL || !/^https?:\/\//i.test(baseURL)) {
    throw new Error("invalid base_url");
  }
  const baseOrigin = new URL(baseURL).origin;
  const timeoutMs = Number(cfg.timeout_ms) > 0 ? Math.min(Number(cfg.timeout_ms), 35000) : 25000;
  const extraHeaders = cfg.headers && typeof cfg.headers === "object" ? cfg.headers : {};

  const launchOpts = {
    headless: true,
    args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"],
  };
  const proxyURL = String(cfg.proxy_url || process.env.HTTPS_PROXY || process.env.HTTP_PROXY || "").trim();
  if (proxyURL) {
    launchOpts.proxy = { server: proxyURL };
  }

  const browser = await playwright.chromium.launch(launchOpts);
  const apiURLs = new Set();
  const pageURLs = new Set();
  const hashRoutes = new Set();
  const forms = [];
  let hasPasswordInput = false;
  let spaFramework = "";

  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      extraHTTPHeaders: extraHeaders,
    });
    const page = await context.newPage();
    page.setDefaultTimeout(Math.min(timeoutMs, 10000));

    // Intercept same-origin XHR/Fetch API requests triggered by SPA boot
    page.on("request", (req) => {
      try {
        const rt = req.resourceType();
        if (rt === "xhr" || rt === "fetch") {
          const u = new URL(req.url());
          if (u.origin === baseOrigin) {
            apiURLs.add(u.origin + u.pathname + u.search);
          }
        }
      } catch {}
    });

    await page.goto(`${baseURL}/`, { waitUntil: "domcontentloaded", timeout: timeoutMs });
    await page.waitForLoadState("networkidle", { timeout: 6000 }).catch(() => {});
    await page.waitForTimeout(800);

    const domInfo = await page.evaluate((origin) => {
      const links = new Set();
      const hashes = new Set();
      let fw = "";
      if (document.querySelector("[ng-version], app-root")) fw = "Angular";
      else if (document.querySelector("#__next") || window.__NEXT_DATA__) fw = "Next.js";
      else if (document.querySelector("#root, [data-reactroot]")) fw = "React";
      else if (document.querySelector("#app[data-v-app]")) fw = "Vue";

      for (const el of document.querySelectorAll("a[href], [routerlink]")) {
        const href = el.getAttribute("href") || el.getAttribute("routerlink") || "";
        if (!href) continue;
        if (href.startsWith("#/") || href.includes("/#/")) {
          hashes.add(href.slice(href.indexOf("#/")));
          continue;
        }
        try {
          const u = new URL(href, origin + "/");
          if (u.origin === origin) {
            links.add(u.origin + u.pathname + u.search);
          }
        } catch {}
      }

      const foundForms = [];
      let pwdFound = Boolean(document.querySelector('input[type="password"]'));
      for (const f of document.querySelectorAll("form")) {
        const inputs = Array.from(f.querySelectorAll("input, textarea, select"))
          .map((i) => i.getAttribute("name") || i.getAttribute("id") || i.getAttribute("type") || "")
          .filter(Boolean)
          .slice(0, 15);
        foundForms.push({
          action: f.getAttribute("action") || "",
          method: (f.getAttribute("method") || "get").toLowerCase(),
          inputs,
        });
      }
      // Also capture standalone SPA search/input boxes outside <form>
      const standaloneInputs = Array.from(document.querySelectorAll("input:not(form input)"))
        .map((i) => i.getAttribute("name") || i.getAttribute("id") || i.getAttribute("placeholder") || i.getAttribute("type") || "")
        .filter(Boolean)
        .slice(0, 12);

      return {
        framework: fw,
        links: Array.from(links).slice(0, 60),
        hashes: Array.from(hashes).slice(0, 40),
        forms: foundForms.slice(0, 15),
        standaloneInputs,
        hasPasswordInput: pwdFound,
        title: document.title || "",
      };
    }, baseOrigin);

    spaFramework = domInfo.framework || "";
    hasPasswordInput = Boolean(domInfo.hasPasswordInput);
    for (const u of domInfo.links || []) pageURLs.add(u);
    for (const h of domInfo.hashes || []) hashRoutes.add(h);
    for (const f of domInfo.forms || []) forms.push(f);

    // If a login hash route was spotted (or standard Angular /#/login), probe it once to inspect login form/API
    const loginHash = Array.from(hashRoutes).find((h) => /login|signin|auth/i.test(h)) || (spaFramework === "Angular" ? "#/login" : "");
    if (loginHash && !hasPasswordInput) {
      await page.goto(`${baseURL}/${loginHash}`, { waitUntil: "domcontentloaded", timeout: 8000 }).catch(() => {});
      await page.waitForLoadState("networkidle", { timeout: 4000 }).catch(() => {});
      await page.waitForTimeout(400);
      const loginCheck = await page.evaluate(() => ({
        hasPwd: Boolean(document.querySelector('input[type="password"]')),
        inputs: Array.from(document.querySelectorAll("input"))
          .map((i) => i.getAttribute("name") || i.getAttribute("id") || i.getAttribute("type") || "")
          .filter(Boolean)
          .slice(0, 10),
      })).catch(() => ({ hasPwd: false, inputs: [] }));
      if (loginCheck.hasPwd) {
        hasPasswordInput = true;
        forms.push({ action: loginHash, method: "post", inputs: loginCheck.inputs });
      }
    }

    process.stdout.write(
      JSON.stringify({
        ok: true,
        framework: spaFramework,
        api_urls: Array.from(apiURLs).slice(0, 60),
        page_urls: Array.from(pageURLs).slice(0, 60),
        hash_routes: Array.from(hashRoutes).slice(0, 40),
        forms,
        has_password_input: hasPasswordInput,
        standalone_inputs: domInfo.standaloneInputs || [],
      }) + "\n",
    );
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  process.stdout.write(JSON.stringify({ ok: false, error: String(err?.message || err) }) + "\n");
  process.exit(1);
});
