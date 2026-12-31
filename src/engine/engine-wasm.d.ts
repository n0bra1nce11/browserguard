// Shape of the loader that wasm-bindgen generates into dist/wasm/engine.js.
export default function init(input: { module_or_path: WebAssembly.Module | BufferSource }): Promise<unknown>;
export function initSync(input: { module: WebAssembly.Module | BufferSource }): unknown;
export function call(request: string): string;
export class PackageSession {
  constructor(bytes: Uint8Array, options: string);
  open(): string;
  step(): string;
  finish(): string;
  free(): void;
}
