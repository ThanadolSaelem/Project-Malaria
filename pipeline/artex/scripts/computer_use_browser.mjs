#!/usr/bin/env node
/**
 * Project-Malaria — Persistent Interactive Browser Daemon for Computer Use
 * =========================================================================
 * Line-delimited JSON-RPC over stdin/stdout, spawned lazily by ARTEX Go backend.
 *
 * Key properties:
 *  - Isolated persistent BrowserContext per session key (e.g. "conv-411", "task-58")
 *  - Automatically routes HTTP/HTTPS through ARTEX's recording proxy (:8788) when set
 *    so every AI & human click/login/XHR shows up in Malaria's Traffic Monitor
 *  - Assigns deterministic DOM refs (r1..rN) to visible interactive elements so text-only
 *    and vision models alike can click/fill/select reliably, plus coordinate fallback (x, y)
 *  - Supports chained `then` actions (up to 8 steps) in a single RPC call
 *  - Supports live human takeover interactions (click, type, key, scroll, navigate, tabs)
 */

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
let playwright;
try {
  playwright = require("/usr/local/lib/node_modules/playwright");
} catch {
  playwright = require("playwright");
}

const VIEWPORT = { width: 1280, height: 800 };
const MAX_REFS = 60;
const MAX_TEXT_CHARS = 3000;
const PROXY_URL = (process.env.ARTEX_BROWSER_PROXY || process.env.HTTP_PROXY || "").trim();
const DATA_DIR = (process.env.ARTEX_DATA_DIR || "/app/data").trim();
const CHROMIUM_EXEC = (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || "").trim();

let browser = null;
const sessions = new Map(); // sessionKey -> { context, pages: Page[], activeIdx, lastPngBase64, lastUpdated, version, refsMeta }

function resolveExecutable() {
  if (CHROMIUM_EXEC && fs.existsSync(CHROMIUM_EXEC)) return CHROMIUM_EXEC;
  for (const cand of ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"]) {
    if (fs.existsSync(cand)) return cand;
  }
  return undefined;
}

async function ensureBrowser() {
  if (browser && browser.isConnected()) return browser;
  const launchOpts = {
    headless: true,
    args: [
      "--no-sandbox",
      "--disable-setuid-sandbox",
      "--disable-dev-shm-usage",
      "--disable-blink-features=AutomationControlled",
      "--window-size=1280,800",
    ],
  };
  const exe = resolveExecutable();
  if (exe) launchOpts.executablePath = exe;
  browser = await playwright.chromium.launch(launchOpts);
  browser.on("disconnected", () => {
    browser = null;
    sessions.clear();
  });
  return browser;
}

async function ensureSession(sessionKey) {
  const key = String(sessionKey || "default").replace(/[^a-zA-Z0-9._-]/g, "_") || "default";
  let sess = sessions.get(key);
  if (sess && sess.context) {
    // Drop closed pages cleanly
    sess.pages = sess.pages.filter((p) => !p.isClosed());
    if (sess.pages.length === 0) {
      const page = await sess.context.newPage();
      attachPageListeners(sess, page);
      sess.pages.push(page);
      sess.activeIdx = 0;
    }
    if (sess.activeIdx >= sess.pages.length) sess.activeIdx = sess.pages.length - 1;
    return sess;
  }

  const b = await ensureBrowser();
  const ctxOpts = {
    viewport: VIEWPORT,
    ignoreHTTPSErrors: true,
    userAgent:
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  };
  if (PROXY_URL) {
    ctxOpts.proxy = { server: PROXY_URL };
  }
  const context = await b.newContext(ctxOpts);
  context.setDefaultTimeout(8000);
  context.setDefaultNavigationTimeout(18000);

  sess = {
    key,
    context,
    pages: [],
    activeIdx: 0,
    lastFrameBase64: "",
    lastFrameMime: "image/jpeg",
    lastUpdated: 0,
    version: 0,
    refsMeta: new Map(), // ref -> { role, tag, type, label, sensitive }
    consoleErrors: [],
  };

  context.on("page", (newPage) => {
    attachPageListeners(sess, newPage);
    if (!sess.pages.includes(newPage)) {
      sess.pages.push(newPage);
    }
    sess.activeIdx = sess.pages.indexOf(newPage);
  });

  const page = await context.newPage();
  attachPageListeners(sess, page);
  if (!sess.pages.includes(page)) {
    sess.pages.push(page);
  }
  sess.activeIdx = 0;
  sessions.set(key, sess);
  return sess;
}

function attachPageListeners(sess, page) {
  page.on("dialog", async (dialog) => {
    // Auto-dismiss blocking alert/confirm/prompt so Playwright never hangs
    try {
      await dialog.dismiss();
    } catch {
      /* ignore */
    }
  });
  page.on("pageerror", (err) => {
    sess.consoleErrors.push(String(err?.message || err).slice(0, 200));
    if (sess.consoleErrors.length > 10) sess.consoleErrors.shift();
  });
}

function activePage(sess) {
  sess.pages = sess.pages.filter((p) => !p.isClosed());
  if (sess.activeIdx < 0) sess.activeIdx = 0;
  if (sess.activeIdx >= sess.pages.length) sess.activeIdx = Math.max(0, sess.pages.length - 1);
  return sess.pages[sess.activeIdx];
}

function mapCoords(x, y, coordMode) {
  let px = Number(x);
  let py = Number(y);
  if (!Number.isFinite(px) || !Number.isFinite(py)) {
    throw new Error("invalid x/y coordinates");
  }
  if (coordMode === "grid") {
    px = Math.round((Math.max(0, Math.min(1000, px)) / 1000) * VIEWPORT.width);
    py = Math.round((Math.max(0, Math.min(1000, py)) / 1000) * VIEWPORT.height);
  } else {
    px = Math.round(Math.max(0, Math.min(VIEWPORT.width - 1, px)));
    py = Math.round(Math.max(0, Math.min(VIEWPORT.height - 1, py)));
  }
  return { x: px, y: py };
}

// Extract interactive elements with stable data-malaria-ref attributes and compact page text.
async function collectSnapshot(sess, page, { fullPage = false, refFilter = "" } = {}) {
  const url = page.url();
  let title = "";
  try {
    title = await page.title();
  } catch {
    title = "";
  }

  let data = { elements: [], text: "", scroll: { x: 0, y: 0, height: 0, viewHeight: VIEWPORT.height } };
  try {
    data = await page.evaluate(
      ({ maxRefs, maxText, fullPage, refFilter }) => {
        const vw = window.innerWidth || 1280;
        const vh = window.innerHeight || 800;

        function isVisible(el) {
          const style = window.getComputedStyle(el);
          if (!style || style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
            return false;
          }
          const rect = el.getBoundingClientRect();
          if (rect.width < 2 || rect.height < 2) return false;
          if (!fullPage) {
            if (rect.bottom < -40 || rect.top > vh + 40 || rect.right < -40 || rect.left > vw + 40) return false;
          }
          return true;
        }

        function clean(s, limit = 80) {
          return String(s || "")
            .replace(/\s+/g, " ")
            .trim()
            .slice(0, limit);
        }

        function labelFor(el) {
          const aria = el.getAttribute("aria-label") || el.getAttribute("title") || el.getAttribute("placeholder") || "";
          if (aria.trim()) return clean(aria);
          if (el.id) {
            const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
            if (lbl && lbl.textContent) return clean(lbl.textContent);
          }
          const closestLbl = el.closest("label");
          if (closestLbl && closestLbl.textContent) return clean(closestLbl.textContent);
          return clean(el.innerText || el.textContent || el.getAttribute("name") || el.getAttribute("alt") || "");
        }

        const root = refFilter ? document.querySelector(`[data-malaria-ref="${CSS.escape(refFilter)}"]`) || document.body : document.body;
        if (!root) {
          return { elements: [], text: "", scroll: { x: 0, y: 0, height: 0, viewHeight: vh } };
        }

        // Clear old refs on full snapshot so numbering stays clean & predictable
        if (!refFilter) {
          document.querySelectorAll("[data-malaria-ref]").forEach((el) => el.removeAttribute("data-malaria-ref"));
        }

        const selector = [
          "a[href]",
          "button",
          "input:not([type='hidden'])",
          "textarea",
          "select",
          "summary",
          "[role='button']",
          "[role='link']",
          "[role='menuitem']",
          "[role='tab']",
          "[role='checkbox']",
          "[role='radio']",
          "[role='switch']",
          "[role='combobox']",
          "[role='textbox']",
          "[contenteditable='true']",
          "[onclick]",
        ].join(",");

        const nodes = Array.from(root.querySelectorAll(selector));
        const elements = [];
        let idx = 1;
        for (const el of nodes) {
          if (elements.length >= maxRefs) break;
          if (!isVisible(el)) continue;
          const ref = `r${idx++}`;
          el.setAttribute("data-malaria-ref", ref);
          const tag = el.tagName.toLowerCase();
          const role = el.getAttribute("role") || (tag === "a" ? "link" : tag === "button" ? "button" : tag);
          const inputType = tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : "";
          const rect = el.getBoundingClientRect();
          const label = labelFor(el);
          const nameAttr = clean(el.getAttribute("name") || "", 40);
          let val = "";
          if (tag === "input" || tag === "textarea" || tag === "select") {
            if (inputType === "password") {
              val = el.value ? "***" : "";
            } else if (inputType === "checkbox" || inputType === "radio") {
              val = el.checked ? "checked" : "unchecked";
            } else {
              val = clean(el.value || "", 60);
            }
          }
          const href = tag === "a" ? clean(el.getAttribute("href") || "", 100) : "";
          const disabled = Boolean(el.disabled || el.getAttribute("aria-disabled") === "true");
          const sensitive =
            inputType === "password" ||
            /password|passwd|otp|2fa|totp|secret|token|cvv|card|credit|sign\s*in|log\s*in|delete|remove|drop|pay|checkout|purchase/i.test(
              `${label} ${nameAttr} ${el.id || ""} ${el.getAttribute("autocomplete") || ""}`,
            );

          elements.push({
            ref,
            tag,
            role,
            type: inputType,
            label,
            name: nameAttr,
            value: val,
            href,
            disabled,
            sensitive,
            box: {
              x: Math.round(rect.left + rect.width / 2),
              y: Math.round(rect.top + rect.height / 2),
              w: Math.round(rect.width),
              h: Math.round(rect.height),
            },
          });
        }

        // Visible text summary
        const rawText = (root.innerText || "").replace(/\n{3,}/g, "\n\n").trim();
        const text = rawText.length > maxText ? rawText.slice(0, maxText) + "\n…(truncated)" : rawText;

        return {
          elements,
          text,
          scroll: {
            x: Math.round(window.scrollX || 0),
            y: Math.round(window.scrollY || 0),
            height: Math.round(document.documentElement.scrollHeight || 0),
            viewHeight: vh,
          },
        };
      },
      { maxRefs: MAX_REFS, maxText: MAX_TEXT_CHARS, fullPage, refFilter },
    );
  } catch (err) {
    data.text = `(snapshot unavailable: ${err?.message || err})`;
  }

  sess.refsMeta = new Map();
  for (const el of data.elements) {
    sess.refsMeta.set(el.ref, el);
  }

  return {
    url,
    title,
    viewport: VIEWPORT,
    scroll: data.scroll,
    elements: data.elements,
    text: data.text,
    tabs: await listTabs(sess),
    console_errors: sess.consoleErrors.slice(-5),
  };
}

async function listTabs(sess) {
  const out = [];
  for (let i = 0; i < sess.pages.length; i++) {
    const p = sess.pages[i];
    if (p.isClosed()) continue;
    let title = "";
    try {
      title = await p.title();
    } catch {
      title = "";
    }
    out.push({ index: i, url: p.url(), title, active: i === sess.activeIdx });
  }
  return out;
}

async function captureFrame(sess, page, { saveToDisk = false, label = "" } = {}) {
  let buf;
  let mime = "image/jpeg";
  try {
    if (saveToDisk) {
      buf = await page.screenshot({ type: "png", animations: "disabled", timeout: 5000 });
      mime = "image/png";
    } else {
      // JPEG q=72 is 3-5x faster on headless Chromium and 5-8x smaller for live UI streaming
      buf = await page.screenshot({ type: "jpeg", quality: 72, animations: "disabled", timeout: 4500 });
      mime = "image/jpeg";
    }
  } catch {
    return { savedPath: "", hasFrame: Boolean(sess.lastFrameBase64), base64: sess.lastFrameBase64, mime: sess.lastFrameMime };
  }
  const b64 = buf.toString("base64");
  sess.lastFrameBase64 = b64;
  sess.lastFrameMime = mime;
  sess.lastUpdated = Date.now();
  sess.version += 1;

  let savedPath = "";
  if (saveToDisk) {
    const dir = path.join(DATA_DIR, "sessions", sess.key, "screenshots");
    fs.mkdirSync(dir, { recursive: true });
    const safeLabel = String(label || "screen").replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 40) || "screen";
    const fname = `${Date.now()}_${safeLabel}.png`;
    savedPath = path.join(dir, fname);
    fs.writeFileSync(savedPath, buf);
  }
  return { savedPath, hasFrame: true, base64: b64, mime };
}

function refLocator(page, ref) {
  const cleaned = String(ref || "").trim();
  if (!/^r\d+$/.test(cleaned)) {
    throw new Error(`invalid ref "${ref}" (expected format like "r12")`);
  }
  return page.locator(`[data-malaria-ref="${cleaned}"]`).first();
}

function normalizeKey(k) {
  const s = String(k || "").trim();
  if (!s) throw new Error("keys is required");
  const aliases = {
    enter: "Enter",
    return: "Enter",
    tab: "Tab",
    esc: "Escape",
    escape: "Escape",
    space: "Space",
    backspace: "Backspace",
    delete: "Delete",
    up: "ArrowUp",
    down: "ArrowDown",
    left: "ArrowLeft",
    right: "ArrowRight",
    home: "Home",
    end: "End",
    pageup: "PageUp",
    pagedown: "PageDown",
    ctrl: "Control",
    control: "Control",
    cmd: "Meta",
    meta: "Meta",
    alt: "Alt",
    shift: "Shift",
  };
  return s
    .split("+")
    .map((part) => {
      const low = part.trim().toLowerCase();
      return aliases[low] || (part.trim().length === 1 ? part.trim() : part.trim());
    })
    .join("+");
}

async function runSingleAction(sess, page, act, coordMode) {
  const op = String(act.action || "").trim().toLowerCase();
  switch (op) {
    case "navigate": {
      const target = String(act.url || "").trim();
      if (!target) throw new Error("url is required for navigate");
      if (target === "back") {
        await page.goBack({ waitUntil: "domcontentloaded" }).catch(() => {});
      } else if (target === "forward") {
        await page.goForward({ waitUntil: "domcontentloaded" }).catch(() => {});
      } else if (target === "reload") {
        await page.reload({ waitUntil: "domcontentloaded" });
      } else if (/^file:\/\//i.test(target) || /^workspace:\/\//i.test(target)) {
        // Safe local workspace HTML/artifact preview (strictly confined to /app/data/sessions/<key> or /workspace)
        const rawPath = target.replace(/^workspace:\/\//i, "/workspace/").replace(/^file:\/\//i, "");
        const resolved = path.resolve(rawPath);
        const allowedRoots = [
          path.resolve(DATA_DIR, "sessions", sess.key),
          path.resolve("/workspace"),
        ];
        if (!allowedRoots.some((root) => resolved === root || resolved.startsWith(root + path.sep))) {
          throw new Error(`local file access outside workspace/session directory is blocked: "${target}"`);
        }
        if (!fs.existsSync(resolved)) {
          throw new Error(`workspace file not found: "${resolved}"`);
        }
        await page.goto("file://" + resolved, { waitUntil: "domcontentloaded" });
      } else {
        if (!/^https?:\/\//i.test(target)) {
          throw new Error(`only http://, https://, or workspace:// URLs are allowed (got "${target}")`);
        }
        await page.goto(target, { waitUntil: "domcontentloaded" });
        await page.waitForLoadState("networkidle", { timeout: 900 }).catch(() => {});
      }
      return { ok: true, op, url: page.url() };
    }
    case "snapshot":
      return { ok: true, op };
    case "screenshot": {
      const { savedPath } = await captureFrame(sess, page, { saveToDisk: true, label: act.label || "capture" });
      return { ok: true, op, saved_path: savedPath };
    }
    case "zoom": {
      const region = act.region;
      if (!Array.isArray(region) || region.length !== 4) {
        throw new Error("zoom requires region: [left, top, right, bottom]");
      }
      const p1 = mapCoords(region[0], region[1], coordMode);
      const p2 = mapCoords(region[2], region[3], coordMode);
      const x = Math.min(p1.x, p2.x);
      const y = Math.min(p1.y, p2.y);
      const width = Math.max(48, Math.min(VIEWPORT.width - x, Math.abs(p2.x - p1.x)));
      const height = Math.max(48, Math.min(VIEWPORT.height - y, Math.abs(p2.y - p1.y)));
      const buf = await page.screenshot({ type: "png", clip: { x, y, width, height }, timeout: 8000 });
      const dir = path.join(DATA_DIR, "sessions", sess.key, "screenshots");
      fs.mkdirSync(dir, { recursive: true });
      const savedPath = path.join(dir, `${Date.now()}_zoom.png`);
      fs.writeFileSync(savedPath, buf);
      return { ok: true, op, region: { x, y, width, height }, saved_path: savedPath, zoomed: true };
    }
    case "find": {
      const q = String(act.query || "").trim().toLowerCase();
      if (!q) throw new Error("query is required for find");
      const snap = await collectSnapshot(sess, page, { fullPage: true });
      const matches = snap.elements.filter((e) =>
        `${e.ref} ${e.role} ${e.label} ${e.name} ${e.href} ${e.value}`.toLowerCase().includes(q),
      );
      const textLines = String(snap.text || "")
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line && line.toLowerCase().includes(q))
        .slice(0, 15);
      return {
        ok: true,
        op,
        query: act.query,
        matches: matches.slice(0, 30),
        text_matches: textLines,
        total: matches.length,
      };
    }
    case "click":
    case "double_click":
    case "triple_click":
    case "right_click":
    case "middle_click": {
      const button = op === "right_click" ? "right" : op === "middle_click" ? "middle" : "left";
      const clickCount = op === "triple_click" ? 3 : op === "double_click" ? 2 : 1;
      const modifiers = Array.isArray(act.modifiers)
        ? act.modifiers.map((m) => normalizeKey(m)).filter((m) => ["Alt", "Control", "Meta", "Shift"].includes(m))
        : undefined;
      if (act.ref) {
        const loc = refLocator(page, act.ref);
        await loc.scrollIntoViewIfNeeded({ timeout: 2000 }).catch(() => {});
        try {
          await loc.click({ button, clickCount, modifiers, timeout: 4500 });
        } catch (clickErr) {
          // On overlay-heavy sites (e.g. YouTube thumbnails), Playwright's strict hit-test
          // can time out even when the card is visible; fall back to clicking its box center.
          const box = await loc.boundingBox({ timeout: 1500 }).catch(() => null);
          if (box && box.width > 1 && box.height > 1) {
            await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2, { button, clickCount });
          } else {
            throw clickErr;
          }
        }
      } else if (act.x !== undefined && act.y !== undefined) {
        const pt = mapCoords(act.x, act.y, coordMode);
        await page.mouse.click(pt.x, pt.y, { button, clickCount });
      } else {
        throw new Error(`${op} requires either ref or x,y`);
      }
      await page.waitForTimeout(200);
      await page.waitForLoadState("networkidle", { timeout: 800 }).catch(() => {});
      return { ok: true, op };
    }
    case "move":
    case "hover": {
      if (act.ref) {
        await refLocator(page, act.ref).hover({ timeout: 8000 });
      } else if (act.x !== undefined && act.y !== undefined) {
        const pt = mapCoords(act.x, act.y, coordMode);
        await page.mouse.move(pt.x, pt.y);
      } else {
        throw new Error("hover/move requires either ref or x,y");
      }
      await page.waitForTimeout(200);
      return { ok: true, op };
    }
    case "drag": {
      let from;
      let to;
      if (act.ref) {
        const b = await refLocator(page, act.ref).boundingBox();
        if (!b) throw new Error(`element ${act.ref} not visible`);
        from = { x: b.x + b.width / 2, y: b.y + b.height / 2 };
      } else {
        from = mapCoords(act.x, act.y, coordMode);
      }
      if (act.to_ref) {
        const b = await refLocator(page, act.to_ref).boundingBox();
        if (!b) throw new Error(`element ${act.to_ref} not visible`);
        to = { x: b.x + b.width / 2, y: b.y + b.height / 2 };
      } else {
        to = mapCoords(act.to_x, act.to_y, coordMode);
      }
      await page.mouse.move(from.x, from.y);
      await page.mouse.down();
      await page.mouse.move(to.x, to.y, { steps: 10 });
      await page.mouse.up();
      await page.waitForTimeout(250);
      return { ok: true, op };
    }
    case "type":
    case "fill": {
      const text = String(act.text ?? "");
      if (act.ref) {
        const loc = refLocator(page, act.ref);
        await loc.scrollIntoViewIfNeeded({ timeout: 2000 }).catch(() => {});
        if (act.clear !== false && op === "fill") {
          await loc.fill(text, { timeout: 5000 });
        } else {
          await loc.click({ timeout: 5000 });
          if (act.clear) {
            await page.keyboard.press("Control+a").catch(() => {});
            await page.keyboard.press("Backspace").catch(() => {});
          }
          await page.keyboard.type(text, { delay: 8 });
        }
      } else {
        if (act.x !== undefined && act.y !== undefined) {
          const pt = mapCoords(act.x, act.y, coordMode);
          await page.mouse.click(pt.x, pt.y);
        }
        if (act.clear) {
          await page.keyboard.press("Control+a").catch(() => {});
          await page.keyboard.press("Backspace").catch(() => {});
        }
        await page.keyboard.type(text, { delay: 8 });
      }
      if (act.submit) {
        await page.keyboard.press("Enter");
        await page.waitForTimeout(300);
        await page.waitForLoadState("networkidle", { timeout: 900 }).catch(() => {});
      }
      return { ok: true, op, length: text.length, submit: Boolean(act.submit) };
    }
    case "select": {
      if (!act.ref) throw new Error("select requires ref");
      const val = String(act.value ?? act.text ?? "");
      await refLocator(page, act.ref).selectOption(val, { timeout: 8000 });
      await page.waitForTimeout(200);
      return { ok: true, op, value: val };
    }
    case "key": {
      const combo = normalizeKey(act.keys || act.text);
      await page.keyboard.press(combo);
      await page.waitForTimeout(250);
      return { ok: true, op, keys: combo };
    }
    case "scroll": {
      if (act.ref) {
        await refLocator(page, act.ref).scrollIntoViewIfNeeded({ timeout: 8000 });
        await page.waitForTimeout(200);
        return { ok: true, op, ref: act.ref };
      }
      const dir = String(act.direction || "down").toLowerCase();
      const amount = Math.max(1, Math.min(20, Number(act.amount || 4)));
      const delta = amount * 140;
      const dx = dir === "left" ? -delta : dir === "right" ? delta : 0;
      const dy = dir === "up" ? -delta : dir === "down" ? delta : 0;
      if (act.x !== undefined && act.y !== undefined) {
        const pt = mapCoords(act.x, act.y, coordMode);
        await page.mouse.move(pt.x, pt.y);
      }
      await page.mouse.wheel(dx, dy);
      await page.waitForTimeout(250);
      return { ok: true, op, direction: dir, amount };
    }
    case "wait": {
      if (act.text) {
        await page.getByText(String(act.text)).first().waitFor({ timeout: Math.min(15000, Number(act.seconds || 8) * 1000) });
      } else {
        const secs = Math.max(0.1, Math.min(10, Number(act.seconds || 1.5)));
        await page.waitForTimeout(Math.round(secs * 1000));
      }
      return { ok: true, op };
    }
    case "evaluate": {
      const script = String(act.script || "").trim();
      if (!script) throw new Error("script is required for evaluate");
      const result = await page.evaluate(async (body) => {
        const fn = new Function(`return (async () => { ${body} })()`);
        return await fn();
      }, script);
      return { ok: true, op, value: result === undefined ? null : result };
    }
    case "tabs": {
      const sub = String(act.tab_action || "list").toLowerCase();
      if (sub === "new") {
        const p = await sess.context.newPage();
        attachPageListeners(sess, p);
        sess.pages.push(p);
        sess.activeIdx = sess.pages.length - 1;
        if (act.url && /^https?:\/\//i.test(String(act.url))) {
          await p.goto(String(act.url), { waitUntil: "domcontentloaded" });
        }
      } else if (sub === "switch") {
        const idx = Number(act.tab_index ?? 0);
        if (idx < 0 || idx >= sess.pages.length) throw new Error(`tab index ${idx} out of range`);
        sess.activeIdx = idx;
        await sess.pages[idx].bringToFront().catch(() => {});
      } else if (sub === "close") {
        const idx = act.tab_index !== undefined ? Number(act.tab_index) : sess.activeIdx;
        if (sess.pages[idx]) {
          await sess.pages[idx].close().catch(() => {});
          sess.pages.splice(idx, 1);
          if (sess.pages.length === 0) {
            const p = await sess.context.newPage();
            attachPageListeners(sess, p);
            sess.pages.push(p);
          }
          sess.activeIdx = Math.min(sess.activeIdx, sess.pages.length - 1);
        }
      }
      return { ok: true, op, tabs: await listTabs(sess) };
    }
    case "cookies": {
      const cookies = await sess.context.cookies();
      return {
        ok: true,
        op,
        cookies: cookies.slice(0, 60).map((c) => ({
          name: c.name,
          domain: c.domain,
          path: c.path,
          httpOnly: c.httpOnly,
          secure: c.secure,
          sameSite: c.sameSite,
          valuePreview: c.value.length > 48 ? c.value.slice(0, 48) + "…" : c.value,
        })),
      };
    }
    default:
      throw new Error(`unsupported browser action "${op}"`);
  }
}

async function handleRpc(req) {
  const { method, params = {} } = req;

  if (method === "ping") {
    return { ok: true, proxy: PROXY_URL, viewport: VIEWPORT, active_sessions: sessions.size };
  }

  if (method === "close_session") {
    const key = String(params.session || "default").replace(/[^a-zA-Z0-9._-]/g, "_") || "default";
    const sess = sessions.get(key);
    if (sess) {
      await sess.context.close().catch(() => {});
      sessions.delete(key);
    }
    return { ok: true, closed: key };
  }

  if (method === "inspect_ref") {
    const sess = sessions.get(String(params.session || "default").replace(/[^a-zA-Z0-9._-]/g, "_") || "default");
    if (!sess) return { found: false };
    const meta = sess.refsMeta.get(String(params.ref || "").trim());
    return meta ? { found: true, meta } : { found: false };
  }

  if (method === "get_state") {
    const key = String(params.session || "default").replace(/[^a-zA-Z0-9._-]/g, "_") || "default";
    const sess = sessions.get(key);
    if (!sess) {
      return { active: false, session: key, url: "", title: "", viewport: VIEWPORT, tabs: [], version: 0, has_frame: false };
    }
    const page = activePage(sess);
    let title = "";
    try {
      title = await page.title();
    } catch {
      title = "";
    }
    return {
      active: true,
      session: key,
      url: page.url(),
      title,
      viewport: VIEWPORT,
      tabs: await listTabs(sess),
      version: sess.version,
      last_updated: sess.lastUpdated,
      has_frame: Boolean(sess.lastFrameBase64),
    };
  }

  if (method === "get_screenshot") {
    const key = String(params.session || "default").replace(/[^a-zA-Z0-9._-]/g, "_") || "default";
    const sess = sessions.get(key);
    if (!sess) {
      return { has_frame: false, png_base64: "", mime: "image/jpeg", version: 0 };
    }
    if (params.fresh || !sess.lastFrameBase64) {
      const page = activePage(sess);
      await captureFrame(sess, page, { saveToDisk: false });
    }
    return {
      has_frame: Boolean(sess.lastFrameBase64),
      png_base64: sess.lastFrameBase64,
      mime: sess.lastFrameMime || "image/jpeg",
      version: sess.version,
    };
  }

  if (method === "execute") {
    const sess = await ensureSession(params.session);
    const coordMode = params.coord_mode === "grid" ? "grid" : "pixels";
    const steps = Array.isArray(params.actions) ? params.actions.slice(0, 8) : [params];
    const stepResults = [];
    for (let i = 0; i < steps.length; i++) {
      const page = activePage(sess);
      const res = await runSingleAction(sess, page, steps[i], coordMode);
      stepResults.push(res);
    }
    const page = activePage(sess);
    const zoomStep = stepResults.find((s) => s.zoomed && s.saved_path);
    const saveDisk =
      Boolean(params.save_screenshot) ||
      steps.some((a) => {
        const op = String(a.action).toLowerCase();
        return op === "screenshot" || op === "zoom";
      });
    const frame = await captureFrame(sess, page, { saveToDisk: saveDisk && !zoomStep, label: params.label || "step" });
    const onlyFind = steps.length === 1 && String(steps[0].action || "").toLowerCase() === "find";
    const needFull = Boolean(params.full_page);
    const refFilter = typeof params.ref_filter === "string" ? params.ref_filter : "";
    const snap = params.skip_snapshot || onlyFind ? null : await collectSnapshot(sess, page, { fullPage: needFull, refFilter });
    let pageTitle = "";
    if (!snap) {
      try {
        pageTitle = await page.title();
      } catch {
        pageTitle = "";
      }
    }
    return {
      ok: true,
      session: sess.key,
      url: snap ? snap.url : page.url(),
      title: snap ? snap.title : pageTitle,
      viewport: VIEWPORT,
      tabs: snap ? snap.tabs : await listTabs(sess),
      steps: stepResults,
      saved_screenshot: zoomStep?.saved_path || stepResults.find((s) => s.saved_path)?.saved_path || frame.savedPath || "",
      preview_base64: frame.base64 || sess.lastFrameBase64 || "",
      preview_mime: frame.mime || sess.lastFrameMime || "image/jpeg",
      zoomed: Boolean(zoomStep),
      version: sess.version,
      snapshot: snap,
    };
  }

  throw new Error(`unknown RPC method: ${method}`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let rpcQueue = Promise.resolve();

async function processLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch (err) {
    process.stdout.write(JSON.stringify({ id: null, error: `invalid json: ${err.message}` }) + "\n");
    return;
  }
  try {
    const result = await handleRpc(req);
    process.stdout.write(JSON.stringify({ id: req.id ?? null, result }) + "\n");
  } catch (err) {
    process.stdout.write(JSON.stringify({ id: req.id ?? null, error: String(err?.message || err) }) + "\n");
  }
}

rl.on("line", (line) => {
  rpcQueue = rpcQueue.then(() => processLine(line));
});

rl.on("close", () => {
  rpcQueue = rpcQueue.finally(async () => {
    if (browser) await browser.close().catch(() => {});
    process.exit(0);
  });
});

process.on("SIGTERM", async () => {
  if (browser) await browser.close().catch(() => {});
  process.exit(0);
});
