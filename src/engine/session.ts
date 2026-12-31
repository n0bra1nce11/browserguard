import { PackageSession } from '#engine-wasm';
import type { WorkerReply, WorkerRequest } from './protocol.ts';
import { unwrap } from './wasm.ts';

interface Progress { done: boolean; processed: number; total: number; next: number | null }

/** Runs one package analysis step by step until it is done or its time is up. */
export function runPackage(request: Extract<WorkerRequest, { kind: 'package' }>, post: (reply: WorkerReply) => void, now: () => number): unknown {
  const options = { fileName: request.fileName, skip: request.skip, skipScripts: request.skipScripts };
  const session = new PackageSession(new Uint8Array(request.bytes), JSON.stringify(options));
  let progress = unwrap(session.open()) as Progress;
  const end = now() + request.deadline;
  while (!progress.done && now() < end) {
    post({ id: request.id, kind: 'progress', processed: progress.processed, total: progress.total, next: progress.next });
    progress = unwrap(session.step()) as Progress;
  }
  // From here on, a crash is not the fault of the last entry.
  post({ id: request.id, kind: 'progress', processed: progress.processed, total: progress.total, next: null });
  const result = unwrap(session.finish());
  session.free();
  return result;
}
