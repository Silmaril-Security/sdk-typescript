// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import type { Firewall } from "../firewall.js";
import { FirewallBlockedException } from "../exceptions.js";
import type { HookLabel } from "../hooks.js";
import { reportBackground } from "../pending.js";
import type { BlockResult, FirewallMode, MiddlewareOptions } from "../types.js";

export interface Check {
  readonly text: string;
  readonly hook: HookLabel;
  readonly toolName?: string | undefined;
  readonly toolCallId?: string | undefined;
  readonly toolInput?: unknown;
}

export interface EnforcementPlan {
  readonly mode: FirewallMode | undefined;
  /** Shadow and Warn checks that run detached from the model call. */
  readonly background: boolean;
  readonly parallel: boolean;
}

export type Enforce = <T>(
  checks: readonly Check[],
  proceed: () => Promise<T>,
  respond: (content: unknown, check: Check) => T,
  signal?: AbortSignal,
) => Promise<T>;

/**
 * Enforce a model middleware's checks in order. Each check's verdict runs its
 * outcome handlers; a handler's `next()` reaches the next check and finally
 * `proceed`, and one that returns without it replaces the result.
 */
export function createEnforcer(firewall: Firewall, options: MiddlewareOptions, plan: EnforcementPlan): Enforce {
  const identity = (check: Check): { toolName?: string; toolCallId?: string } => ({
    ...(check.toolName === undefined ? {} : { toolName: check.toolName }),
    ...(check.toolCallId === undefined ? {} : { toolCallId: check.toolCallId }),
  });

  const notify = (result: BlockResult, check: Check): void => {
    const mode = plan.mode ?? result.mode ?? "block";
    options.onClassify?.({
      hook: check.hook,
      ...identity(check),
      text: check.text,
      result,
      blocked: result.action !== "allow",
      mode,
      shadowMode: mode === "shadow",
    });
  };

  const one = async <T>(
    check: Check,
    proceed: () => Promise<T>,
    respond: (content: unknown, check: Check) => T,
    signal: AbortSignal | undefined,
  ): Promise<T> => {
    if (!check.text.trim()) {
      return proceed();
    }
    const request = {
      hook: check.hook,
      ...(check.toolName === undefined ? {} : { toolName: check.toolName }),
      ...(plan.mode === undefined ? {} : { mode: plan.mode }),
      ...(options.outcomes === undefined ? {} : { outcomes: options.outcomes }),
    };
    if (plan.background) {
      void firewall.observe(check.text, request).then((result) => {
        if (result !== undefined) notify(result, check);
      }).catch((error: unknown) => reportBackground("onClassify callback threw", error));
      return proceed();
    }
    const classify = (): Promise<BlockResult> => firewall.classify(
      check.text,
      { ...request, ...(signal === undefined ? {} : { signal }) },
    );
    const result = await (plan.parallel ? firewall.pending.submit(classify, undefined, signal) : classify());
    notify(result, check);
    let continued = false;
    let responded = false;
    const returned = await firewall.enforce<T>({
      result,
      text: check.text,
      hook: check.hook,
      ...(check.toolName === undefined ? {} : { toolName: check.toolName }),
      ...(check.toolInput === undefined ? {} : { toolInput: check.toolInput }),
      signal: signal ?? new AbortController().signal,
      outcomes: options.outcomes,
      block: () => {
        const error = new FirewallBlockedException({
          promptText: check.text,
          hook: check.hook,
          ...identity(check),
          result,
        });
        options.onBlocked?.(error);
        throw error;
      },
      respond: (content: unknown) => {
        responded = true;
        return respond(content, check);
      },
    }, () => {
      continued = true;
      return proceed();
    });
    // A handler may return the adapter's own result type. Anything else it
    // returns in place of the call is a reply.
    return continued || responded || (typeof returned === "object" && returned !== null)
      ? returned
      : respond(returned, check);
  };

  return (checks, proceed, respond, signal) => checks.reduceRight<() => ReturnType<typeof proceed>>(
    (next, check) => () => one(check, next, respond, signal),
    proceed,
  )();
}

export function encodedLength(value: string): number {
  return new TextEncoder().encode(value).byteLength;
}

/** The bytes a held stream part is counted as. A part that cannot be serialized counts as over the limit. */
export function estimatedPartSize(part: unknown, maximum: number): number {
  try {
    const serialized = JSON.stringify(part);
    if (serialized === undefined) return 64;
    return Math.min(encodedLength(serialized), maximum + 1);
  } catch {
    return maximum + 1;
  }
}

/** The text of a handler's reply: a string as written, anything else as JSON. */
export function replyText(content: unknown): string {
  if (typeof content === "string") {
    return content;
  }
  try {
    return JSON.stringify(content) ?? String(content);
  } catch {
    return String(content);
  }
}

export interface WrappedModel {
  readonly specificationVersion?: string;
}

export const REPLY_TEXT_ID = "silmaril-firewall-reply";

/** The finish reason and empty usage of a reply no model produced, in the model's specification version. */
export function replyEnding(model: WrappedModel | undefined): { finishReason: unknown; usage: unknown } {
  return model?.specificationVersion === "v2"
    ? {
      finishReason: "stop",
      usage: { inputTokens: undefined, outputTokens: undefined, totalTokens: undefined },
    }
    : {
      finishReason: { unified: "stop", raw: undefined },
      usage: {
        inputTokens: { total: undefined, noCache: undefined, cacheRead: undefined, cacheWrite: undefined },
        outputTokens: { total: undefined, text: undefined, reasoning: undefined },
      },
    };
}

export function replyStream(model: WrappedModel | undefined, text: string): ReadableStream<unknown> {
  return new ReadableStream<unknown>({
    start(controller): void {
      controller.enqueue({ type: "stream-start", warnings: [] });
      controller.enqueue({ type: "text-start", id: REPLY_TEXT_ID });
      controller.enqueue({ type: "text-delta", id: REPLY_TEXT_ID, delta: text });
      controller.enqueue({ type: "text-end", id: REPLY_TEXT_ID });
      controller.enqueue({ type: "finish", ...replyEnding(model) });
      controller.close();
    },
  });
}
