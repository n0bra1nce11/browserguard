import path from 'node:path';
import { defineConfig } from 'vitest/config';
export default defineConfig({
  define: { __TARGET__: JSON.stringify('chromium') },
  resolve: { alias: { '#engine-wasm': path.resolve(import.meta.dirname, 'dist/wasm/engine.js') } },
  test: { include: ['tests/unit/**/*.test.{ts,tsx}'], environment: 'node', restoreMocks: true },
});
