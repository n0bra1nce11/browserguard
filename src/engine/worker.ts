import { callEngine, EngineError, loadEngine } from './wasm.ts';
declare const self: { onmessage: ((e: MessageEvent) => void) | null; postMessage(m: unknown): void; location: Location };
self.onmessage = (event) => {
  const { id, request } = event.data as { id: number; request: object };
  loadEngine(new URL('engine.wasm', self.location.href).href)
    .then(() => { self.postMessage({ id, ok: callEngine(request) }); })
    .catch((e: unknown) => { self.postMessage({ id, error: { code: e instanceof EngineError ? e.code : 'engine_failed', message: e instanceof EngineError ? e.message : 'The engine stopped.' } }); });
};
