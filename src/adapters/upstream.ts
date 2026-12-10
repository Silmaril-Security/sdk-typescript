// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

/**
 * Lets a middleware abort the model call it wraps. The AI SDK hands the object
 * `transformParams` returns to both the wrap function and the model, so the
 * link is found again by that object.
 */
const links = new WeakMap<object, Link>();

interface Link {
  readonly controller: AbortController;
  readonly release?: () => void;
}

/** A copy of `params` whose signal aborts with the caller's signal or through `abortUpstream`. */
export function linkUpstream<P extends { readonly abortSignal?: AbortSignal }>(params: P): P {
  const controller = new AbortController();
  const { signal, release } = either(params.abortSignal, controller);
  const linked = { ...params, abortSignal: signal };
  links.set(linked, release === undefined ? { controller } : { controller, release });
  return linked;
}

/** Abort the model call started with these params. Does nothing for params `linkUpstream` did not return. */
export function abortUpstream(params: object, reason: unknown): void {
  links.get(params)?.controller.abort(reason);
}

/** Run a model call, then stop following the caller's signal for it. */
export async function linkedCall<T>(params: object, call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } finally {
    links.get(params)?.release?.();
  }
}

/** Run a streaming model call, and stop following the caller's signal once its stream ends, fails or is cancelled. */
export async function linkedStream<T extends { readonly stream: ReadableStream<unknown> }>(
  params: object,
  call: () => Promise<T>,
): Promise<T> {
  const release = links.get(params)?.release;
  if (release === undefined) {
    return call();
  }
  let result: T;
  try {
    result = await call();
  } catch (error) {
    release();
    throw error;
  }
  return { ...result, stream: releasing(result.stream, release) };
}

function releasing<C>(stream: ReadableStream<C>, release: () => void): ReadableStream<C> {
  const reader = stream.getReader();
  return new ReadableStream<C>({
    async pull(controller) {
      try {
        const next = await reader.read();
        if (next.done) {
          release();
          controller.close();
        } else {
          controller.enqueue(next.value);
        }
      } catch (error) {
        release();
        throw error;
      }
    },
    async cancel(reason) {
      release();
      await reader.cancel(reason);
    },
  }, { highWaterMark: 0 });
}

function either(caller: AbortSignal | undefined, controller: AbortController): { signal: AbortSignal; release?: () => void } {
  if (caller === undefined) {
    return { signal: controller.signal };
  }
  const any = (AbortSignal as { any?: (signals: AbortSignal[]) => AbortSignal }).any;
  if (any !== undefined) {
    return { signal: any.call(AbortSignal, [caller, controller.signal]) };
  }
  if (caller.aborted) {
    controller.abort(caller.reason);
    return { signal: controller.signal };
  }
  const follow = (): void => controller.abort(caller.reason);
  caller.addEventListener("abort", follow, { once: true });
  return { signal: controller.signal, release: () => caller.removeEventListener("abort", follow) };
}
