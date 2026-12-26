// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import type { Firewall } from "../firewall.js";
import { FirewallBlockedException, FirewallMiddlewareError } from "../exceptions.js";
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
  /** End the call with the caller's abort reason when the signal is aborted as a verdict arrives, after its callback, or once its handlers return. */
  readonly cancellable?: boolean;
}

export type Enforce = <T>(
  checks: readonly Check[],
  proceed: () => Promise<T>,
  respond: (content: unknown, check: Check) => T,
  signal?: AbortSignal,
  decided?: () => void,
) => Promise<T>;

/**
 * Enforce a model middleware's checks in order. Each check's verdict runs its
 * outcome handlers; a handler's `next()` reaches the next check and finally
 * `proceed`. A string a handler returns is a reply; any other value must be one the adapter built.
 */
export function createEnforcer(firewall: Firewall, options: MiddlewareOptions, plan: EnforcementPlan): Enforce {
  const identity = (check: Check): { toolName?: string; toolCallId?: string } => ({
    ...(check.toolName === undefined ? {} : { toolName: check.toolName }),
    ...(check.toolCallId === undefined ? {} : { toolCallId: check.toolCallId }),
  });

  const notify = (result: BlockResult, check: Check): void => {
    const mode = plan.mode ?? result.mode ?? "block";
    if (!options.onClassify) return;
    try {
      void Promise.resolve(options.onClassify({
        hook: check.hook,
        ...identity(check),
        text: check.text,
        result,
        blocked: result.action !== "allow",
        mode,
        shadowMode: mode === "shadow",
      })).catch((error: unknown) => reportBackground("onClassify callback threw", error));
    } catch (error) {
      reportBackground("onClassify callback threw", error);
    }
  };

  const one = async <T>(
    check: Check,
    proceed: () => Promise<T>,
    respond: (content: unknown, check: Check) => T,
    signal: AbortSignal | undefined,
    decided: (() => void) | undefined,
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
    decided?.();
    if (plan.cancellable) signal?.throwIfAborted();
    notify(result, check);
    if (plan.cancellable) signal?.throwIfAborted();
    const built = new Set<unknown>();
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
        if (options.onBlocked) {
          try {
            void Promise.resolve(options.onBlocked(error)).catch(
              (cause: unknown) => reportBackground("onBlocked callback threw", cause),
            );
          } catch (cause) {
            reportBackground("onBlocked callback threw", cause);
          }
        }
        throw error;
      },
      respond: (content: unknown) => {
        const reply = respond(content, check);
        built.add(reply);
        return reply;
      },
    }, async () => {
      const proceeded = await proceed();
      built.add(proceeded);
      return proceeded;
    });
    if (plan.cancellable) signal?.throwIfAborted();
    if (built.has(returned)) return returned;
    if (typeof returned !== "string") {
      throw new FirewallMiddlewareError(
        `the ${check.hook} handler returned a value that is not a reply; return next(), ctx.respond(content) or a string`,
      );
    }
    return respond(returned, check);
  };

  return (checks, proceed, respond, signal, decided) => checks.reduceRight<() => ReturnType<typeof proceed>>(
    (next, check) => () => one(check, next, respond, signal, decided),
    proceed,
  )();
}

export function toolInputOf(input: unknown): unknown {
  if (typeof input !== "string") return input;
  try {
    const parsed: unknown = JSON.parse(input);
    return typeof parsed === "object" && parsed !== null ? parsed : input;
  } catch (error) {
    if (error instanceof SyntaxError) return input;
    throw error;
  }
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
  if (typeof content === "string") return content;
  try {
    return JSON.stringify(content) ?? String(content);
  } catch {
    return String(content);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stopped(finishReason: unknown): unknown {
  return isRecord(finishReason) ? { ...finishReason, unified: "stop", raw: undefined } : "stop";
}

interface GeneratedPart {
  readonly type?: string;
}

/** A generated result: AI SDK 5 and later return ordered content parts, earlier shapes text and tool calls. */
export interface GeneratedResult {
  readonly text?: string;
  readonly toolCalls?: readonly unknown[];
  readonly content?: readonly GeneratedPart[];
  readonly finishReason?: unknown;
}

/**
 * The model's result with a handler's reply as its whole turn. Tool calls and
 * the tool parts that refer to them are dropped with the text, because a reply
 * ends the checks that would have screened them.
 */
export function withReply<TResult extends GeneratedResult>(result: TResult, text: string): TResult {
  const kept = (result.content ?? []).filter((part) => part?.type !== "text" && !part?.type?.startsWith("tool-"));
  return {
    ...result,
    ...(Array.isArray(result.content) ? { content: [{ type: "text", text }, ...kept] } : { text }),
    ...(Array.isArray(result.toolCalls) ? { toolCalls: [] } : {}),
    finishReason: stopped(result.finishReason),
  };
}

interface TurnPart {
  readonly type?: string;
  readonly textDelta?: string;
  readonly delta?: string;
  readonly finishReason?: unknown;
}

/**
 * Rewrites the stream parts not yet released once a reply replaced the model's
 * turn: the first text delta carries the reply, later text and every tool part
 * are dropped, and the finish part stops.
 */
export function repliedTurn(text: string): (part: unknown) => unknown[] {
  let replied = false;
  return (chunk) => {
    const part = chunk as TurnPart;
    if (part?.type === "text-delta") {
      if (replied) return [];
      replied = true;
      return [{ ...part, ...(part.textDelta === undefined ? { delta: text } : { textDelta: text }) }];
    }
    if (part?.type?.startsWith("tool-") || part?.type === "raw") return [];
    return part?.type === "finish" ? [{ ...part, finishReason: stopped(part.finishReason) }] : [chunk];
  };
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
