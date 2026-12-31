// One way to use the interface in both browsers: find things by their visible name, then
// act with the browser's own trusted input.
import path from 'node:path';
import { By } from 'selenium-webdriver';
import { root, until } from './harness.mjs';

const locate = (kind, name) => {
  const clean = (t) => (t ?? '').replace(/\s+/g, ' ').trim();
  const shown = (e) => e.checkVisibility({ visibilityProperty: true });
  const labelled = (e) => [e.getAttribute('aria-label'), ...[...(e.labels ?? [])].map((l) => l.querySelector('.label')?.textContent ?? l.textContent), document.getElementById(e.getAttribute('aria-labelledby') ?? '')?.textContent].map(clean);
  const top = [...document.querySelectorAll('dialog[open]')].at(-1) ?? document;
  const find = (selector, match) => [...top.querySelectorAll(selector)].find(match) ?? null;
  if (kind === 'button') return find('button,a,summary,[role=button]', (e) => shown(e) && (clean(e.textContent) === name || clean(e.getAttribute('aria-label')) === name));
  if (kind === 'field') return find('input,select,textarea', (e) => labelled(e).includes(name));
  return null;
};
const source = `return (${locate})(arguments[0], arguments[1])`;

export function driver(browser, target) {
  const chromium = browser.family === 'chromium';
  const element = (kind, name) => until(async () => {
    if (!chromium) return target.executeScript(source, kind, name);
    return (await target.evaluateHandle(`(${locate})(${JSON.stringify(kind)}, ${JSON.stringify(name)})`)).asElement();
  }, { label: `${kind} "${name}"` });
  const evaluate = (fn, ...args) => (chromium
    ? target.evaluate(`(${fn})(...${JSON.stringify(args)})`)
    : target.executeAsyncScript(`const done = arguments[arguments.length - 1]; Promise.resolve((${fn})(...${JSON.stringify(args)})).then(done, (e) => done({ failed: String(e) }))`));
  const text = () => evaluate(() => [...document.querySelectorAll('dialog[open]')].at(-1)?.innerText ?? document.body.innerText);
  return {
    evaluate, text, element,
    click: async (name) => { await (await element('button', name)).click(); },
    has: (kind, name) => evaluate(`(k, n) => (${locate})(k, n) !== null`, kind, name),
    fill: async (name, value) => { const e = await element('field', name); if (chromium) await e.fill(value); else { await e.clear(); await e.sendKeys(value); } },
    choose: async (name, option) => { const e = await element('field', name); if (chromium) await e.selectOption({ label: option }); else await e.findElement(By.xpath(`.//option[normalize-space()="${option}"]`)).click(); },
    toggle: async (name) => { await (await element('field', name)).click(); },
    file: async (name, ...files) => { const e = await element('field', name); if (chromium) await e.setInputFiles(files); else await e.sendKeys(files.join('\n')); },
    go: async (section) => { await evaluate((s) => { location.hash = `#/${s}`; }, section); },
    see: (wanted) => until(async () => (await text()).toLowerCase().includes(wanted.toLowerCase()), { label: `text "${wanted}"` }).catch(async (e) => { throw new Error(`${e.message}\n--- page ---\n${(await text()).slice(0, 2500)}`); }),
    gone: (wanted) => until(async () => !(await text()).toLowerCase().includes(wanted.toLowerCase()), { label: `"${wanted}" to disappear` }),
    size: async (width, height) => { if (chromium) await target.setViewportSize({ width, height }); else await target.manage().window().setRect({ width, height }); },
    shot: async (file) => { if (chromium) await target.screenshot({ path: file }); else { const { writeFile } = await import('node:fs/promises'); await writeFile(file, await target.takeScreenshot(), 'base64'); } },
  };
}

/** Answers the browser's own permission dialog the way a person would. */
export async function answerPrompt(browser, allow) {
  if (browser.family === 'chromium') {
    const { execFileSync } = await import('node:child_process');
    const env = { ...process.env, DISPLAY: browser.screen };
    const windows = () => { try { return execFileSync('xdotool', ['search', '--onlyvisible', '--name', 'BrowserGuard'], { env }).toString().trim().split('\n').filter(Boolean); } catch { return []; } };
    await until(() => windows().length > 0, { label: 'permission dialog' });
    await new Promise((r) => { setTimeout(r, 900); }); // the dialog ignores input that comes too early
    await browser.key(...(allow ? ['Tab', 'Return'] : ['Escape']));
    return;
  }
  await until(() => browser.chrome(`
    const w = Services.wm.getMostRecentWindow('navigator:browser');
    const n = w.PopupNotifications.panel.querySelector('popupnotification');
    if (w.PopupNotifications.panel.state !== 'open' || !n) return false;
    (args[0] ? n.button : n.secondaryButton).click(); return true;`, allow).then((r) => { if (r?.failed) throw new Error(r.failed); return r; }), { label: 'permission prompt' });
}

const fixture = (name) => path.join(root, 'tests/fixtures/extensions', name);
/** Installs and removes harmless test extensions while the browser runs. */
export async function manage(browser) {
  if (browser.family === 'chromium') {
    const cdp = await browser.context.browser().newBrowserCDPSession();
    return { install: async (name) => (await cdp.send('Extensions.loadUnpacked', { path: fixture(name) })).id, remove: async (id) => { await cdp.send('Extensions.uninstall', { id }); } };
  }
  const { writeXpi } = await import('./harness.mjs');
  return { install: async (name) => browser.driver.installAddon(writeXpi(fixture(name), name), true), remove: async (id) => { await browser.driver.uninstallAddon(id); } };
}
