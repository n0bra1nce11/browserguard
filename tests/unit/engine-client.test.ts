import { readFileSync } from 'node:fs';
import { zipSync, strToU8 } from 'fflate';
import { describe, expect, it, vi } from 'vitest';
import { EngineClient, type WorkerLike } from '../../src/engine/client.ts';
import type { WorkerReply, WorkerRequest } from '../../src/engine/protocol.ts';
import { runPackage } from '../../src/engine/session.ts';
import init, { call } from '#engine-wasm';

/** Runs scripted behaviour in place of a worker thread. */
class FakeWorker implements WorkerLike {
  static started: FakeWorker[] = [];
  onmessage: ((e: { data: WorkerReply }) => void) | null = null;
  onerror: ((e: unknown) => void) | null = null;
  terminated = false;
  seen: WorkerRequest[] = [];
  constructor(private readonly behaviour: (request: WorkerRequest, reply: (m: WorkerReply) => void, run: number) => void) { FakeWorker.started.push(this); }
  postMessage(m: WorkerRequest) { this.seen.push(m); queueMicrotask(() => { this.behaviour(m, (r) => { if (!this.terminated) this.onmessage?.({ data: r }); }, FakeWorker.started.length); }); }
  terminate() { this.terminated = true; }
}
const client = (behaviour: ConstructorParameters<typeof FakeWorker>[0], timeouts = {}) => { FakeWorker.started = []; return new EngineClient(() => new FakeWorker(behaviour), timeouts); };
const file = () => new Uint8Array([1, 2, 3]).buffer;

describe('engine client', () => {
  it('refuses oversized input before it starts a worker', async () => {
    const c = client(() => undefined);
    await expect(c.analyzePackage(new ArrayBuffer(20 * 1024 * 1024 + 1), 'a.zip')).rejects.toMatchObject({ code: 'input_too_large' });
    expect(FakeWorker.started).toHaveLength(0);
  });
  it('replaces a crashed worker and skips the file that crashed it', async () => {
    const c = client((m, reply, run) => {
      if (run === 1) { reply({ id: m.id, kind: 'progress', processed: 1, total: 5, next: 7 }); reply({ id: m.id, kind: 'error', code: 'engine_trap', message: '' }); }
      else reply({ id: m.id, kind: 'result', value: 'ok' });
    });
    expect(await c.analyzePackage(file(), 'a.zip')).toBe('ok');
    expect(FakeWorker.started[0]?.terminated).toBe(true);
    expect(FakeWorker.started[1]?.seen[0]).toMatchObject({ skip: [{ index: 7, reason: 'engine_trap' }] });
  });
  it('gives up after three crashes', async () => {
    let entry = 0;
    const c = client((m, reply) => { reply({ id: m.id, kind: 'progress', processed: 0, total: 9, next: entry++ }); reply({ id: m.id, kind: 'error', code: 'engine_trap', message: '' }); });
    await expect(c.analyzePackage(file(), 'a.zip')).rejects.toMatchObject({ code: 'engine_trap' });
    expect(FakeWorker.started.length).toBeLessThanOrEqual(5);
  });
  it('after repeated crashes it reads the package once more without scripts', async () => {
    let entry = 0;
    const c = client((m, reply) => {
      if (m.kind === 'package' && m.skipScripts) { reply({ id: m.id, kind: 'result', value: 'without scripts' }); return; }
      reply({ id: m.id, kind: 'progress', processed: 0, total: 9, next: entry++ }); reply({ id: m.id, kind: 'error', code: 'engine_trap', message: '' });
    });
    expect(await c.analyzePackage(file(), 'a.zip')).toBe('without scripts');
  });
  it('kills a stuck worker and returns inventory without scripts', async () => {
    const c = client((m, reply) => { if (m.kind === 'package' && m.skipScripts) reply({ id: m.id, kind: 'result', value: 'inventory' }); else reply({ id: m.id, kind: 'progress', processed: 0, total: 1, next: 0 }); }, { package: 20, grace: 10 });
    expect(await c.analyzePackage(file(), 'a.zip')).toBe('inventory');
    expect(FakeWorker.started[0]?.terminated).toBe(true);
    expect(FakeWorker.started[1]?.seen[0]).toMatchObject({ skipScripts: true, skip: [{ index: 0, reason: 'engine_timeout' }] });
  });
  it('skips only the file that makes no progress, and still reads the other scripts', async () => {
    const c = client((m, reply, run) => {
      if (run > 1) { reply({ id: m.id, kind: 'result', value: 'others read' }); return; }
      reply({ id: m.id, kind: 'progress', processed: 0, total: 9, next: 3 }); reply({ id: m.id, kind: 'progress', processed: 1, total: 9, next: 4 });
    }, { package: 5000, stall: 20 });
    expect(await c.analyzePackage(file(), 'a.zip')).toBe('others read');
    expect(FakeWorker.started[0]?.terminated).toBe(true);
    expect(FakeWorker.started[1]?.seen[0]).toMatchObject({ skipScripts: false, skip: [{ index: 4, reason: 'engine_timeout' }] });
  });
  it('does not stop a package that is large but makes progress', async () => {
    const c = client((m, reply) => {
      let n = 0;
      const step = () => { if (n === 8) reply({ id: m.id, kind: 'result', value: 'done' }); else { reply({ id: m.id, kind: 'progress', processed: n, total: 8, next: n++ }); setTimeout(step, 20); } };
      step();
    }, { package: 5000, stall: 100 });
    expect(await c.analyzePackage(file(), 'a.zip')).toBe('done');
    expect(FakeWorker.started).toHaveLength(1);
  });
  it('stops at once when cancelled', async () => {
    const c = client(() => undefined);
    const stop = new AbortController();
    const result = c.analyzePackage(file(), 'a.zip', { signal: stop.signal });
    await vi.waitFor(() => { expect(FakeWorker.started).toHaveLength(1); });
    stop.abort();
    await expect(result).rejects.toMatchObject({ code: 'cancelled' });
    expect(FakeWorker.started[0]?.terminated).toBe(true);
  });
  it('passes engine errors through and keeps the worker', async () => {
    const c = client((m, reply) => { reply({ id: m.id, kind: 'error', code: 'request_invalid', message: 'no' }); });
    await expect(c.call({ op: 'x' })).rejects.toMatchObject({ code: 'request_invalid' });
    expect(FakeWorker.started[0]?.terminated).toBe(false);
  });
});

describe('real WebAssembly engine', () => {
  const ready = init({ module_or_path: readFileSync(new URL('../../dist/wasm/engine_bg.wasm', import.meta.url)) });
  const run = (files: Record<string, string>, deadline = 30_000) => {
    const bytes = zipSync(Object.fromEntries(Object.entries(files).map(([k, v]) => [k, strToU8(v)])));
    return runPackage({ id: 1, kind: 'package', bytes: bytes.slice().buffer, fileName: 'p.zip', deadline, skip: [], skipScripts: false }, () => undefined, () => performance.now()) as { report: { complete: boolean; limitations: { code: string }[] }; findings: { ruleId: string }[] };
  };
  const manifest = '{"manifest_version":3,"name":"x","version":"1"}';
  it('analyzes a package', async () => {
    await ready;
    const r = run({ 'manifest.json': manifest, 'a.js': 'eval(x)' });
    expect(r.report.complete).toBe(true);
    expect(r.findings.map((f) => f.ruleId)).toContain('BG-PKG-003');
  });
  it('returns a partial report when the time is up', async () => {
    await ready;
    const r = run({ 'manifest.json': manifest, 'a.js': 'eval(x)' }, -1);
    expect(r.report.complete).toBe(false);
    expect(r.report.limitations.map((l) => l.code)).toContain('analysis_incomplete');
  });
  it.each([['brackets', '('], ['arrows', 'a=>'], ['ternaries', 'a?b:'], ['ifs', 'if(a)'], ['else chain', 'if(a){}else '], ['templates', '`${'], ['calls', 'a()'], ['members', 'a.b.'], ['commas', 'a,'], ['classes', 'class A{x=']])('survives extreme %s', async (_n, unit) => {
    await ready;
    for (const n of [200, 5_000, 200_000]) {
      const r = run({ 'manifest.json': manifest, 'a.js': `${unit.repeat(n)}1`.replace(/a\.b\.1$/, 'c') });
      expect(r.report).toBeTruthy();
    }
    expect(JSON.parse(call('{"op":"info"}')).ok).toBeTruthy();
  });
});
