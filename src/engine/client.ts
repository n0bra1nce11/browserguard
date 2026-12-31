// Page-side access to the analysis worker: deadlines, cancellation and crash recovery.
import { MAX_INPUT_BYTES, PACKAGE_BUDGET_MS, type WorkerReply, type WorkerRequest } from './protocol.ts';

export class AnalysisError extends Error {
  constructor(readonly code: string, message: string) { super(message); this.name = 'AnalysisError'; }
}
export interface WorkerLike {
  onmessage: ((e: { data: WorkerReply }) => void) | null;
  onerror: ((e: unknown) => void) | null;
  postMessage(message: WorkerRequest, transfer?: Transferable[]): void;
  terminate(): void;
}
export interface PackageOptions { signal?: AbortSignal; onProgress?: (processed: number, total: number) => void }

const MAX_CRASHES = 3;
type Outcome = { value: unknown } | { code: string; message: string; entry: number | null; stalled?: boolean };

export class EngineClient {
  private worker: WorkerLike | null = null;
  private nextId = 1;
  private readonly timeouts: { call: number; package: number; grace: number; stall: number };
  /** One request at a time, so stopping a worker never loses someone else's request. */
  private tail: Promise<unknown> = Promise.resolve();

  constructor(private readonly start: () => WorkerLike, timeouts: { call?: number; package?: number; grace?: number; stall?: number } = {}) {
    this.timeouts = { call: 15_000, package: PACKAGE_BUDGET_MS, grace: 5_000, stall: 10_000, ...timeouts };
  }

  call<T = unknown>(request: object): Promise<T> {
    return this.queued(async () => {
      const r = await this.send({ id: this.nextId++, kind: 'call', request }, this.timeouts.call);
      if ('value' in r) return r.value as T;
      throw new AnalysisError(r.code, r.message);
    });
  }

  analyzePackage<T = unknown>(bytes: ArrayBuffer, fileName: string, options: PackageOptions = {}): Promise<T> {
    if (bytes.byteLength > MAX_INPUT_BYTES) return Promise.reject(new AnalysisError('input_too_large', 'The file is larger than the 20 MiB limit.'));
    return this.queued(async () => {
      const skip: { index: number; reason: string }[] = [];
      let skipScripts = false;
      let deadline = this.timeouts.package;
      for (let crashes = 0; ;) {
        const r = await this.send({ id: this.nextId++, kind: 'package', bytes, fileName, deadline, skip: [...skip], skipScripts }, deadline + this.timeouts.grace, options);
        if ('value' in r) return r.value as T;
        const crashed = r.code === 'engine_trap' || r.code === 'engine_timeout';
        crashes += 1;
        // After too many crashes, one last try leaves all scripts unread and says so in the report.
        if (!crashed || skipScripts) throw new AnalysisError(r.code, r.message);
        if (r.entry !== null) skip.push({ index: r.entry, reason: r.code });
        if ((r.code === 'engine_timeout' && !r.stalled) || r.entry === null || crashes > MAX_CRASHES) { skipScripts = true; deadline = Math.min(deadline, 10_000); }
      }
    });
  }

  dispose(): void { this.stop(); }

  private queued<T>(work: () => Promise<T>): Promise<T> {
    const run = this.tail.then(work, work);
    this.tail = run.catch(() => undefined);
    return run;
  }

  private stop(): void { this.worker?.terminate(); this.worker = null; }

  private send(request: WorkerRequest, timeout: number, options: PackageOptions = {}): Promise<Outcome> {
    return new Promise((resolve) => {
      let entry: number | null = null;
      const finish = (outcome: Outcome, replace: boolean) => {
        clearTimeout(timer);
        clearTimeout(stall);
        options.signal?.removeEventListener('abort', cancel);
        if (replace) this.stop();
        resolve(outcome);
      };
      // One file that never ends must not cost the results of all the others.
      let stall: ReturnType<typeof setTimeout> | undefined;
      const watch = () => {
        clearTimeout(stall);
        if (entry === null) return;
        stall = setTimeout(() => { finish({ code: 'engine_timeout', message: 'One file took too long.', entry, stalled: true }, true); }, this.timeouts.stall);
      };
      const cancel = () => { finish({ code: 'cancelled', message: 'The analysis was cancelled.', entry: null }, true); };
      const timer = setTimeout(() => { finish({ code: 'engine_timeout', message: 'The analysis took too long and was stopped.', entry }, true); }, timeout);
      if (options.signal?.aborted) { cancel(); return; }
      options.signal?.addEventListener('abort', cancel);
      this.worker ??= this.start();
      this.worker.onerror = () => { finish({ code: 'engine_trap', message: 'The analysis engine stopped.', entry }, true); };
      this.worker.onmessage = ({ data }) => {
        if (data.id !== request.id) return;
        if (data.kind === 'progress') { entry = data.next; watch(); options.onProgress?.(data.processed, data.total); }
        else if (data.kind === 'result') finish({ value: data.value }, false);
        else finish({ code: data.code, message: data.message, entry }, data.code === 'engine_trap');
      };
      this.worker.postMessage(request);
    });
  }
}
