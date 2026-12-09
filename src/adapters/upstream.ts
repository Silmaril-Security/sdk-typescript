// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

/**
 * Lets a middleware abort the model call it wraps. The AI SDK hands the object
 * `transformParams` returns to both the wrap function and the model, so the
 * controller is found again by that object.
 */
const controllers = new WeakMap<object, AbortController>();

/** A copy of `params` whose signal aborts with the caller's signal or through `abortUpstream`. */
export function linkUpstream<P extends { readonly abortSignal?: AbortSignal }>(params: P): P {
  const controller = new AbortController();
  const linked = { ...params, abortSignal: either(params.abortSignal, controller) };
  controllers.set(linked, controller);
  return linked;
}

/** Abort the model call started with these params. Does nothing for params `linkUpstream` did not return. */
export function abortUpstream(params: object, reason: unknown): void {
  controllers.get(params)?.abort(reason);
}

function either(caller: AbortSignal | undefined, controller: AbortController): AbortSignal {
  if (caller === undefined) {
    return controller.signal;
  }
  // Node 20.0 to 20.2 predate AbortSignal.any.
  const any = (AbortSignal as { any?: (signals: AbortSignal[]) => AbortSignal }).any;
  if (any !== undefined) {
    return any.call(AbortSignal, [caller, controller.signal]);
  }
  if (caller.aborted) {
    controller.abort(caller.reason);
  } else {
    caller.addEventListener("abort", () => controller.abort(caller.reason), { once: true });
  }
  return controller.signal;
}
