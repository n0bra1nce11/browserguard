// Dedicated worker. It holds the engine and no browser privileges beyond its own files.
import type { WorkerReply, WorkerRequest } from './protocol.ts';
import { runPackage } from './session.ts';
import { callEngine, EngineError, loadEngine } from './wasm.ts';

declare const self: { onmessage: ((e: MessageEvent<WorkerRequest>) => void) | null; postMessage(m: WorkerReply): void; location: Location };
self.onmessage = async ({ data }) => {
  try {
    await loadEngine(new URL('engine.wasm', self.location.href).href);
    const value = data.kind === 'call' ? callEngine(data.request) : runPackage(data, (m) => { self.postMessage(m); }, () => performance.now());
    self.postMessage({ id: data.id, kind: 'result', value });
  } catch (error) {
    const known = error instanceof EngineError;
    // Anything else means that the WebAssembly instance stopped and must be replaced.
    self.postMessage({ id: data.id, kind: 'error', code: known ? error.code : 'engine_trap', message: known ? error.message : 'The analysis engine stopped.' });
  }
};
