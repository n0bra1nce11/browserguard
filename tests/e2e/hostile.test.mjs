// Hostile files, hostile names and other extensions, in real browsers.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { strToU8, zipSync } from 'fflate';
import { launchChromium, launchFirefox, root, temp } from './harness.mjs';
import { answerPrompt, driver, manage } from './page.mjs';

const dir = temp('hostile');
const save = (name, data) => { const p = path.join(dir, name); writeFileSync(p, data); return p; };
const manifest = (name, extra = {}) => strToU8(JSON.stringify({ manifest_version: 3, name, version: '1.0', ...extra }));
const deep = `${'['.repeat(150_000)}${']'.repeat(150_000)}`;
const chain = `a${'.b'.repeat(200_000)}`;
const files = {
  bomb: save('bomb.zip', zipSync({ 'manifest.json': manifest('Bomb'), ...Object.fromEntries([1, 2, 3, 4, 5, 6].map((i) => [`big${i}.js`, new Uint8Array(40 * 1024 * 1024).fill(32)])) }, { level: 9 })),
  deep: save('deep.zip', zipSync({ 'manifest.json': manifest('Deep'), 'deep.js': strToU8(deep), 'chain.js': strToU8(chain), 'fine.js': strToU8('chrome.cookies.getAll({})') })),
  // Passes the check for nesting. The parser then repeats its work until the memory limit stops it.
  memory: save('memory.zip', zipSync({ 'manifest.json': manifest('Memory'), 'a.js': strToU8(`of/1,${'x as[[([{['.repeat(60)}`), 'fine.js': strToU8('chrome.cookies.getAll({})') })),
  paths: save('paths.zip', zipSync({ 'manifest.json': manifest('Paths'), '../../outside.js': strToU8('1'), '<img src=x onerror=alert(1)>.js': strToU8('1') })),
  active: save('active.zip', zipSync({ 'manifest.json': manifest('Active', { icons: { 16: 'i.svg' } }), 'i.svg': strToU8('<svg xmlns="http://www.w3.org/2000/svg" onload="window.pwned=1"><script>window.pwned=1</script></svg>'), 'm.wasm': new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]), 'p.html': strToU8('<script src="https://tracker.invalid/x.js"></script><meta http-equiv="refresh" content="0;url=https://tracker.invalid/">') })),
};

function hostile(name, launch) {
  describe(name, () => {
    let b; let ui; let page; let ext; let stranger;
    before(async () => {
      b = await launch(); ext = await manage(b); await ext.install('markup'); stranger = await ext.install('stranger');
      page = await b.open('dashboard.html'); ui = driver(b, page); await ui.go('analysis'); await ui.see('No files analyzed yet');
      await ui.evaluate(() => { window.beat = { longest: 0, last: performance.now() }; setInterval(() => { const n = performance.now(); window.beat.longest = Math.max(window.beat.longest, n - window.beat.last); window.beat.last = n; }, 20); });
    });
    after(async () => { await b?.close(); });
    const analyze = async (file) => { await ui.file('Choose package or manifest files', file); await ui.see(path.basename(file)); };
    const intact = async () => { assert.equal(await ui.evaluate(() => window.pwned === undefined && document.querySelector('main img, main script, main svg, main iframe') === null), true); };

    it('limits a file that unpacks to a huge size', async () => { await analyze(files.bomb); await ui.click('Bomb 1.0'); await ui.see('only partly read'); });
    it('survives code that is nested to break parsers', async () => { await ui.go('analysis'); await analyze(files.deep); await ui.click('Deep 1.0'); await ui.see('cookies.getAll'); await ui.see('nested'); });
    it('skips only the file that uses up the memory of the engine', async () => {
      await ui.go('analysis'); await ui.file('Choose package or manifest files', files.memory);
      await ui.click('Memory 1.0'); await ui.see('cookies.getAll'); await ui.see('only partly read'); await intact();
    });
    it('shows unsafe names as text', async () => { await ui.go('analysis'); await analyze(files.paths); await ui.click('Paths 1.0'); await ui.click('Show the list'); await ui.see('outside.js'); await ui.see('<img src=x onerror=alert(1)>.js'); await intact(); });
    it('never activates pages, pictures or WebAssembly from a file', async () => { await ui.go('analysis'); await analyze(files.active); await ui.click('Active 1.0'); await ui.click('Show the list'); await ui.see('m.wasm'); await intact(); assert.ok(!(b.requests ?? []).some((r) => r.includes('tracker.invalid'))); });
    it('kept the page responsive all the time', async () => { const longest = await ui.evaluate(() => window.beat.longest); console.log(`${name}: longest pause ${Math.round(longest)} ms`); assert.ok(longest < 1000, `${longest}`); });
    it('shows hostile extension names as text', async () => {
      await ui.go('permission-center'); await ui.click('Turn on extension access'); await answerPrompt(b, true); await ui.see('Extension access is on');
      await ui.go('extensions'); await ui.click('Refresh list'); await ui.see('<img src=x onerror=alert(1)>'); await ui.click('<img src=x onerror=alert(1)>'); await ui.see('<script>window.pwned=1</script>gnp.exe'); await intact();
    });
    it('does not answer other extensions', async () => {
      const id = new URL(b.base).host;
      if (b.family === 'chromium') {
        const p = await b.context.newPage(); await p.goto(`chrome-extension://${stranger}/page.html`);
        const r = await p.evaluate((target) => new Promise((done) => { chrome.runtime.sendMessage(target, { v: 1, op: 'status' }, (x) => { done(x === undefined ? `none: ${chrome.runtime.lastError?.message}` : 'answered'); }); }), id);
        assert.match(r, /^none/);
        const framed = await p.evaluate((u) => new Promise((done) => { const f = document.createElement('iframe'); f.src = u; f.onload = () => { let readable = false; try { readable = f.contentDocument !== null; } catch { /* closed */ } done(readable); }; document.body.append(f); setTimeout(() => { done(false); }, 1500); }), `${b.base}dashboard.html`);
        assert.equal(framed, false);
        assert.ok(!p.frames().some((f) => f.url().startsWith(b.base)), 'BrowserGuard was framed');
        await p.close();
      } else {
        const r = await b.chrome(`const { WebExtensionPolicy } = Cu.getGlobalForObject(Services); const p = WebExtensionPolicy.getByID('stranger@test.invalid'); return p ? p.mozExtensionHostname : null;`);
        assert.equal(typeof r, 'string');
        await b.driver.get(`moz-extension://${r}/page.html`);
        const answer = await b.driver.executeAsyncScript("const done = arguments[1]; browser.runtime.sendMessage(arguments[0], { v: 1, op: 'status' }).then((x) => done(x === undefined ? 'none' : 'answered'), () => done('none'))", 'browserguard@n0bra1nce11.github.io');
        assert.equal(answer, 'none');
      }
    });
    if (name === 'chromium') it('reads a package that Chromium itself signed', async () => {
      const source = path.join(dir, 'signed'); cpSync(path.join(root, 'tests/fixtures/extensions/reader'), source, { recursive: true });
      execFileSync(process.env.BG_CHROMIUM ?? '/usr/bin/chromium', ['--headless', '--no-first-run', `--user-data-dir=${path.join(dir, 'pack-profile')}`, `--pack-extension=${source}`], { stdio: 'ignore', timeout: 20_000 });
      assert.ok(existsSync(`${source}.crx`));
      await ui.go('analysis'); await analyze(`${source}.crx`); await ui.click('Reader Helper 1.2.0'); await ui.see('Claimed identifier'); await ui.see('signature');
    });
    it('reported no errors in the page', () => { if (page.problems) assert.deepEqual(page.problems, []); });
  });
}
if (process.env.BG_ONLY !== 'firefox') hostile('chromium', launchChromium);
if (process.env.BG_ONLY !== 'chromium') hostile('firefox', launchFirefox);
