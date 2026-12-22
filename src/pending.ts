// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

/** Classifications that run beside the host flow and are joined at a later boundary. */

import { AsyncLocalStorage } from "node:async_hooks";

import { isOutcomesCompatibilityError } from "./exceptions.js";

export const DEFAULT_MAX_CONCURRENT = 32;
export const DEFAULT_MAX_QUEUED = 64;
const BACKGROUND_RETRIES = 1;
const retryLimit = new AsyncLocalStorage<number>();

/** Retries allowed for the current request; background classifications retry once. */
export function retryBudget(maxRetries: number): number {
  return Math.min(maxRetries, retryLimit.getStore() ?? maxRetries);
}

export function conversationId(metadata: Readonly<Record<string, unknown>> | undefined): string | undefined {
  const value = metadata?.conversationId;
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

export function validateLimit(name: string, value: number): number {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(`Firewall: ${name} must be a positive integer, got ${value}`);
  }
  return value;
}

/** Report a background classification that failed or was not started. */
export function reportBackground(message: string, error?: unknown): void {
  // eslint-disable-next-line no-console
  console.warn(`silmaril.firewall: ${message}`, ...(error === undefined ? [] : [error]));
}

/** Wait for a conversation's earlier classifications, or until the caller aborts. */
function settled(gate: Promise<unknown>, signal: AbortSignal | undefined): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const onAbort = (): void => reject(signal?.reason);
    signal?.addEventListener("abort", onAbort, { once: true });
    void gate.then(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    });
  });
}

/** Sends classifications for one conversation in the order they were started. */
export class PendingVerdicts {
  private readonly gates = new Map<string, Promise<unknown>>();
  private readonly depths = new Map<string, number>();
  private readonly outstanding = new Set<Promise<unknown>>();
  private readonly waiting: Array<() => void> = [];
  private readonly flushes = new Set<{ unevaluated?: Error }>();
  private draining: Promise<void> | undefined;
  private running = 0;
  private background = 0;

  constructor(
    private readonly maxConcurrent: number,
    private readonly maxQueued: number,
  ) {}

  /**
   * Start a classification the caller joins by awaiting the returned promise.
   * An aborted signal stops it waiting for its turn; later classifications keep their order.
   */
  submit<T>(call: () => Promise<T>, conversation?: string, signal?: AbortSignal): Promise<T> {
    const pending = this.start(call, conversation, signal);
    pending.catch(() => undefined);
    return pending;
  }

  /** Start a classification nobody joins; failures are reported, never thrown. */
  observe<T>(call: () => Promise<T>, conversation?: string): Promise<T | undefined> {
    const conversationFull = conversation !== undefined
      && (this.depths.get(conversation) ?? 0) >= this.maxQueued;
    if (conversationFull || this.background >= this.maxConcurrent * this.maxQueued) {
      reportBackground("dropped background classification: queue is full");
      return Promise.resolve(undefined);
    }
    this.background++;
    if (conversation !== undefined) {
      this.depths.set(conversation, (this.depths.get(conversation) ?? 0) + 1);
    }
    const pending = this.start(() => retryLimit.run(BACKGROUND_RETRIES, call), conversation, undefined);
    const release = (): void => {
      this.background--;
      if (conversation === undefined) {
        return;
      }
      const depth = (this.depths.get(conversation) ?? 1) - 1;
      if (depth > 0) {
        this.depths.set(conversation, depth);
      } else {
        this.depths.delete(conversation);
      }
    };
    pending.then(release, release);
    return pending.catch((error: unknown) => {
      reportBackground("background classification failed", error);
      if (isOutcomesCompatibilityError(error)) {
        for (const flush of this.flushes) flush.unevaluated ??= error;
      }
      return undefined;
    });
  }

  /**
   * Wait until every classification started so far has finished. Rejects with
   * the first `OutcomesCompatibilityError` a background classification hit
   * while this drain waited, which nothing else would surface; a later drain
   * does not see it.
   */
  async drain(): Promise<void> {
    const flush: { unevaluated?: Error } = {};
    this.flushes.add(flush);
    try {
      do {
        this.draining ??= this.settle().finally(() => {
          this.draining = undefined;
        });
        await this.draining;
      } while (this.outstanding.size > 0);
    } finally {
      this.flushes.delete(flush);
    }
    if (flush.unevaluated !== undefined) {
      throw flush.unevaluated;
    }
  }

  private async settle(): Promise<void> {
    while (this.outstanding.size > 0) {
      await Promise.allSettled([...this.outstanding]);
    }
  }

  private start<T>(
    call: () => Promise<T>,
    conversation: string | undefined,
    signal: AbortSignal | undefined,
  ): Promise<T> {
    const previous = conversation === undefined ? undefined : this.gates.get(conversation);
    const pending = this.run(call, previous, signal);
    this.outstanding.add(pending);
    if (conversation !== undefined) {
      // A cancelled classification settles early, so its successors wait for its predecessor too.
      const gate = Promise.allSettled([previous, pending]).then(() => undefined);
      this.gates.set(conversation, gate);
      void gate.then(() => {
        if (this.gates.get(conversation) === gate) {
          this.gates.delete(conversation);
        }
      });
    }
    const finish = (): void => {
      this.outstanding.delete(pending);
    };
    pending.then(finish, finish);
    return pending;
  }

  private async run<T>(
    call: () => Promise<T>,
    previous: Promise<unknown> | undefined,
    signal: AbortSignal | undefined,
  ): Promise<T> {
    signal?.throwIfAborted();
    if (previous !== undefined) {
      await settled(previous, signal);
    }
    await this.acquire(signal);
    try {
      return await call();
    } finally {
      const next = this.waiting.shift();
      if (next) {
        next();
      } else {
        this.running--;
      }
    }
  }

  private acquire(signal: AbortSignal | undefined): Promise<void> {
    signal?.throwIfAborted();
    if (this.running < this.maxConcurrent) {
      this.running++;
      return Promise.resolve();
    }
    return new Promise<void>((resolve, reject) => {
      const onAbort = (): void => {
        const position = this.waiting.indexOf(grant);
        if (position >= 0) {
          this.waiting.splice(position, 1);
          reject(signal?.reason);
        }
      };
      const grant = (): void => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      };
      this.waiting.push(grant);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }
}

/**
 * Run an operation behind the check that decides its result: after it, or
 * beside it when `parallel`. `decide` resolves with the operation's result, by
 * calling `join`, or with a replacement, and calls `decided` when its verdict
 * arrives. Until then a parallel operation's failure ends the call at once;
 * after it the failure reaches the handlers through `join`. An operation whose
 * result was not returned is aborted, unless it has already failed, and its
 * result discarded.
 */
export async function alongside<T>(
  decide: (join: () => Promise<T>, decided: () => void) => Promise<T>,
  run: () => PromiseLike<T>,
  parallel: boolean,
  discard: (result: T) => void = () => undefined,
  abort: (reason: unknown) => void = () => undefined,
): Promise<T> {
  let produced: { readonly value: T } | undefined;
  let running: Promise<T> | undefined;
  let rejected = false;
  const start = (): Promise<T> => running ??= Promise.resolve().then(run).then(
    (value) => {
      produced = { value };
      return value;
    },
    (error: unknown) => {
      rejected = true;
      throw error;
    },
  );
  let decided = !parallel;
  const failed = parallel
    ? new Promise<never>((_resolve, reject) => start().catch((error: unknown) => {
      if (!decided) reject(error);
    }))
    : new Promise<never>(() => undefined);
  failed.catch(() => undefined);
  const drop = (reason: unknown): void => {
    if (running === undefined) return;
    if (!rejected) abort(reason);
    running.then(discard, () => undefined);
  };
  try {
    const result = await Promise.race([failed, decide(start, () => { decided = true; })]);
    if (produced === undefined || !Object.is(produced.value, result)) {
      drop(new DOMException("An outcome handler replaced the result", "AbortError"));
    }
    return result;
  } catch (error) {
    drop(error);
    throw error;
  }
}

const enclosing = new AsyncLocalStorage<readonly object[]>();

/** Run a deferred decision so that a join made from inside it waits only for verdicts deferred inside it. */
export function decision<T>(run: () => Promise<T>): Promise<T> {
  return enclosing.run([...enclosing.getStore() ?? [], {}], run);
}

interface DeferredVerdict {
  readonly promise: Promise<unknown>;
  readonly deferredInside: readonly object[];
  passed: boolean;
  failed: boolean;
  failure: unknown;
}

/**
 * Pending verdicts grouped by the execution that must join them. A scope keeps
 * its verdicts until it is dropped, so concurrent joiners wait for the same
 * checks and a failure reaches every later boundary of that execution.
 */
export class Deferred {
  private readonly scopes = new Map<string, DeferredVerdict[]>();

  add(scope: string, promise: Promise<unknown>): void {
    const verdict: DeferredVerdict = {
      promise, deferredInside: enclosing.getStore() ?? [], passed: false, failed: false, failure: undefined,
    };
    promise.then(
      () => { verdict.passed = true; },
      (error: unknown) => {
        verdict.failed = true;
        verdict.failure = error;
      },
    );
    const verdicts = this.scopes.get(scope) ?? [];
    verdicts.push(verdict);
    this.scopes.set(scope, verdicts);
  }

  /**
   * Wait for the scope's verdicts and throw the first failure. A join made from
   * inside a decision waits only for the verdicts deferred inside it.
   */
  async join(scope: string): Promise<void> {
    const inside = enclosing.getStore() ?? [];
    for (const verdict of [...this.scopes.get(scope) ?? []]) {
      if (!inside.every((entered) => verdict.deferredInside.includes(entered))) continue;
      await verdict.promise.catch(() => undefined);
      if (verdict.failed) {
        throw verdict.failure;
      }
    }
    const unfinished = (this.scopes.get(scope) ?? []).filter((verdict) => !verdict.passed);
    if (unfinished.length > 0) {
      this.scopes.set(scope, unfinished);
    } else {
      this.scopes.delete(scope);
    }
  }

  /** Throw the failure of a verdict that has already landed, without waiting for the rest. */
  check(scope: string): void {
    const landed = this.scopes.get(scope)?.find((verdict) => verdict.failed);
    if (landed !== undefined) {
      throw landed.failure;
    }
  }

  /** True when every verdict in every scope has passed. */
  idle(): boolean {
    return [...this.scopes.values()].every((verdicts) => verdicts.every((verdict) => verdict.passed));
  }

  /** Resolve once every verdict known now has settled, whether it passed or failed. */
  async settled(): Promise<void> {
    await Promise.allSettled([...this.scopes.values()].flat().map((verdict) => verdict.promise));
  }

  /** Forget a scope once its execution has ended. */
  drop(scope: string): void {
    this.scopes.delete(scope);
  }

  clear(): void {
    this.scopes.clear();
  }
}
