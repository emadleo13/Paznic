import { parseRenewSiteScanLeaseResult } from "./scan-coordination";

export class ScanLeaseLostError extends Error {
  constructor(message = "scan lease ownership could not be confirmed") {
    super(message);
    this.name = "ScanLeaseLostError";
  }
}

export class ScanDeadlineError extends Error {
  constructor() {
    super("scan worker reached its hard deadline");
    this.name = "ScanDeadlineError";
  }
}

export type ScanLeaseRenewal = () => Promise<unknown>;
export type ScanHeartbeatSchedule = (callback: () => void, delayMs: number) => () => void;

const defaultSchedule: ScanHeartbeatSchedule = (callback, delayMs) => {
  const timer = setTimeout(callback, delayMs);
  return () => clearTimeout(timer);
};

/**
 * One serialized lease renewal loop. A failed or unconfirmed renewal aborts
 * the shared work signal; there is never more than one renewal RPC in flight.
 */
export class ScanLeaseHeartbeat {
  private readonly controller = new AbortController();
  private readonly schedule: ScanHeartbeatSchedule;
  private readonly intervalMs: number;
  private cancelTimer: (() => void) | null = null;
  private pending: Promise<void> | null = null;
  private started = false;
  private stopped = false;

  constructor(
    private readonly renew: ScanLeaseRenewal,
    options: { intervalMs?: number; schedule?: ScanHeartbeatSchedule } = {},
  ) {
    this.intervalMs = options.intervalMs ?? 20_000;
    this.schedule = options.schedule ?? defaultSchedule;
  }

  get signal(): AbortSignal {
    return this.controller.signal;
  }

  start(): void {
    if (this.started) throw new Error("scan lease heartbeat already started");
    this.started = true;
    this.scheduleNext();
  }

  assertOwned(): void {
    throwIfAborted(this.signal);
  }

  /** Stop the periodic loop, await any in-flight call, then renew synchronously. */
  async renewBeforeFinalize(): Promise<void> {
    this.stopped = true;
    this.clearTimer();
    await this.pending;
    this.assertOwned();
    await this.performRenewal();
    this.assertOwned();
  }

  async stopAndWait(): Promise<void> {
    this.stopped = true;
    this.clearTimer();
    await this.pending;
  }

  private scheduleNext(): void {
    if (this.stopped || this.signal.aborted) return;
    this.cancelTimer = this.schedule(() => {
      this.cancelTimer = null;
      this.pending = this.performRenewal();
      void this.pending.then(() => {
        this.pending = null;
        this.scheduleNext();
      }, () => {
        this.pending = null;
      });
    }, this.intervalMs);
  }

  private async performRenewal(): Promise<void> {
    if (this.signal.aborted) return;
    try {
      const row = parseRenewSiteScanLeaseResult(await this.renew());
      if (!row.renewed) throw new ScanLeaseLostError("database rejected scan lease renewal");
    } catch (error) {
      const lost = error instanceof ScanLeaseLostError
        ? error
        : new ScanLeaseLostError(error instanceof Error ? `lease renewal failed: ${error.message}` : "lease renewal failed");
      if (!this.signal.aborted) this.controller.abort(lost);
      throw lost;
    }
  }

  private clearTimer(): void {
    this.cancelTimer?.();
    this.cancelTimer = null;
  }
}

export function throwIfAborted(signal?: AbortSignal): void {
  if (!signal?.aborted) return;
  const reason = signal.reason;
  if (reason instanceof Error) throw reason;
  throw new Error("operation cancelled");
}

/** Wait for cancellable intent even when an underlying transport cannot abort. */
export async function awaitWithAbort<T>(promise: PromiseLike<T> | Promise<T>, signal?: AbortSignal): Promise<T> {
  throwIfAborted(signal);
  if (!signal) return await promise;
  let removeAbort: () => void = () => {};
  const aborted = new Promise<never>((_, reject) => {
    const onAbort = () => reject(signal.reason instanceof Error ? signal.reason : new Error("operation cancelled"));
    signal.addEventListener("abort", onAbort, { once: true });
    removeAbort = () => signal.removeEventListener("abort", onAbort);
  });
  try {
    return await Promise.race([Promise.resolve(promise), aborted]);
  } finally {
    removeAbort();
  }
}

export function combineAbortSignals(signals: AbortSignal[]): AbortSignal {
  const active = signals.filter(Boolean);
  if (active.length === 1) return active[0]!;
  return AbortSignal.any(active);
}
