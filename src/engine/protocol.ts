// Messages between a page and the analysis worker.
export interface Limits { maxInputBytes: number; [name: string]: number }
export type WorkerRequest =
  | { id: number; kind: 'call'; request: object }
  | { id: number; kind: 'package'; bytes: ArrayBuffer; fileName: string; deadline: number; skip: { index: number; reason: string }[]; skipScripts: boolean };
export type WorkerReply =
  | { id: number; kind: 'result'; value: unknown }
  | { id: number; kind: 'error'; code: string; message: string }
  /** Sent before each entry is read, so a crash can be traced to it. */
  | { id: number; kind: 'progress'; processed: number; total: number; next: number | null };

export const MAX_INPUT_BYTES = 20 * 1024 * 1024;
export const PACKAGE_BUDGET_MS = 30_000;
