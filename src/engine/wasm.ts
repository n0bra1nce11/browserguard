// Loads the bundled engine. Only the packaged file is ever compiled.
import init, { call } from '#engine-wasm';

export class EngineError extends Error {
  constructor(readonly code: string, message: string) { super(message); this.name = 'EngineError'; }
}

export function unwrap(json: string): unknown {
  const reply = JSON.parse(json) as { ok?: unknown; error?: { code: string; message: string } };
  if (reply.error) throw new EngineError(reply.error.code, reply.error.message);
  return reply.ok;
}

let loading: Promise<void> | null = null;
export function loadEngine(wasmUrl: string): Promise<void> {
  loading ??= (async () => {
    const response = await fetch(wasmUrl);
    await init({ module_or_path: await response.arrayBuffer() });
  })().catch((error: unknown) => { loading = null; throw error; });
  return loading;
}
export const callEngine = (request: object): unknown => unwrap(call(JSON.stringify(request)));
