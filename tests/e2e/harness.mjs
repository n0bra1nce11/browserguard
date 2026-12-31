// Real-browser harness. Each launch uses a new temporary profile and is deleted afterwards.
import { execFile, spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { zipSync } from 'fflate';
import { chromium } from 'playwright';
import { Builder } from 'selenium-webdriver';
import firefox from 'selenium-webdriver/firefox.js';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { GECKO_ID } from '../../scripts/manifest.mjs';

const run = promisify(execFile);
export const root = path.resolve(import.meta.dirname, '../..');
export const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
const CHROMIUM = process.env.BG_CHROMIUM ?? '/usr/bin/chromium';
const FIREFOX = process.env.BG_FIREFOX ?? '/usr/bin/firefox-esr';
const UUID = 'b0a7c1de-0000-4000-8000-000000000001';

export async function until(check, { timeout = Number(process.env.BG_WAIT ?? 15_000), label = 'condition' } = {}) {
  const end = Date.now() + timeout;
  let last;
  while (Date.now() < end) {
    try { const v = await check(); if (v) return v; } catch (e) { last = e; }
    await sleep(100);
  }
  throw new Error(`Timed out waiting for ${label}${last ? `: ${last.message}` : ''}`);
}

export async function startDisplay() {
  const p = spawn('Xvfb', ['-displayfd', '1', '-screen', '0', '1400x1000x24', '-nolisten', 'tcp'], { stdio: ['ignore', 'pipe', 'ignore'] });
  const display = await new Promise((resolve, reject) => {
    p.stdout.once('data', (d) => { resolve(`:${String(d).trim()}`); });
    p.once('error', reject);
    p.once('exit', () => { reject(new Error('Xvfb did not start')); });
  });
  return { display, stop: () => { p.kill(); } };
}

/** A new folder that is deleted when the test process ends. */
export function temp(name) {
  const folder = mkdtempSync(path.join(tmpdir(), `browserguard-${name}-`));
  process.once('exit', () => { rmSync(folder, { recursive: true, force: true }); });
  return folder;
}

export async function launchChromium({ extensions = [path.join(root, 'dist/chromium')], profile = temp('chromium'), keepProfile = false } = {}) {
  const screen = await startDisplay();
  const context = await chromium.launchPersistentContext(profile, {
    executablePath: CHROMIUM, headless: false, viewport: { width: 1280, height: 860 },
    ignoreDefaultArgs: ['--disable-extensions', '--disable-component-extensions-with-background-pages'],
    args: [`--load-extension=${extensions.join()}`, '--no-first-run', '--ozone-platform=x11', '--enable-unsafe-extension-debugging'],
    env: { ...process.env, DISPLAY: screen.display },
  });
  const isOurs = async (w) => (await w.evaluate(() => chrome.runtime.getManifest().name).catch(() => '')) === 'BrowserGuard';
  const worker = await until(async () => { for (const w of context.serviceWorkers()) if (await isOurs(w)) return w; return null; }, { label: 'service worker' });
  const base = new URL('/', worker.url()).href;
  const requests = [];
  context.on('request', (r) => { requests.push(r.url()); });
  return {
    family: 'chromium', context, base, profile, requests, version: context.browser()?.version(),
    open: async (page) => { const p = await context.newPage(); p.problems = []; p.on('pageerror', (e) => p.problems.push(String(e))); p.on('console', (m) => { if (m.type() === 'error') p.problems.push(m.text()); }); await p.goto(base + page); return p; },
    /** Presses a key in whichever native dialog has focus. */
    key: async (...keys) => { await run('xdotool', ['key', '--delay', '80', ...keys], { env: { ...process.env, DISPLAY: screen.display } }); },
    /** Stops the background worker, as the browser does after about 30 idle seconds. */
    stopBackground: async (page) => {
      const cdp = await context.newCDPSession(page);
      let stopped = false;
      cdp.on('ServiceWorker.workerVersionUpdated', (e) => { for (const v of e.versions) if (v.runningStatus === 'stopped') stopped = true; });
      await cdp.send('ServiceWorker.enable'); await cdp.send('ServiceWorker.stopAllWorkers');
      await until(() => stopped, { label: 'the worker to stop' }); await cdp.detach();
    },
    screen: screen.display,
    close: async () => { await context.close(); screen.stop(); if (!keepProfile) rmSync(profile, { recursive: true, force: true }); },
  };
}

export function zipDirectory(dir) {
  const files = {};
  for (const f of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (f.isFile()) { const p = path.join(f.parentPath, f.name); files[path.relative(dir, p).split(path.sep).join('/')] = new Uint8Array(readFileSync(p)); }
  }
  return zipSync(files, { mtime: new Date('2020-01-01T00:00:00Z') });
}
export function writeXpi(dir, name) {
  const folder = temp('xpi');
  const file = path.join(folder, `${name}.xpi`);
  writeFileSync(file, zipDirectory(dir));
  return file;
}

export async function launchFirefox({ dir = path.join(root, 'dist/firefox') } = {}) {
  const options = new firefox.Options().setBinary(FIREFOX).addArguments('-headless')
    .setPreference('extensions.webextensions.uuids', JSON.stringify({ [GECKO_ID]: UUID }))
    .setPreference('extensions.background.idle.timeout', 3000)
    .setPreference('datareporting.policy.dataSubmissionEnabled', false).setPreference('app.update.enabled', false);
  const service = new firefox.ServiceBuilder(process.env.BG_GECKODRIVER ?? 'geckodriver').addArguments('--allow-system-access');
  const driver = await new Builder().forBrowser('firefox').setFirefoxOptions(options).setFirefoxService(service).build();
  await driver.manage().window().setRect({ width: 1280, height: 900 });
  await driver.installAddon(writeXpi(dir, 'browserguard'), true);
  const base = `moz-extension://${UUID}/`;
  const caps = await driver.getCapabilities();
  return {
    family: 'firefox', driver, base, version: caps.get('browserVersion'),
    open: async (page) => { await driver.get(base + page); return driver; },
    /** Runs code with browser privileges, standing in for a person using the browser's own UI. */
    chrome: async (script, ...args) => {
      await driver.setContext(firefox.Context.CHROME);
      try { return await driver.executeAsyncScript(`const done = arguments[arguments.length - 1]; (async (args) => { ${script} })([...arguments].slice(0, -1)).then(done, (e) => done({ failed: String(e) }));`, ...args); } finally { await driver.setContext(firefox.Context.CONTENT); }
    },
    close: async () => { await driver.quit(); },
  };
}
