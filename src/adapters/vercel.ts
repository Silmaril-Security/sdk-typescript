// Copyright (c) 2024-2025 Silmaril Security Inc. All rights reserved.
// PROPRIETARY AND CONFIDENTIAL

import type { Firewall } from "../firewall.js";
import { FirewallBlockedException } from "../exceptions.js";
import { HookLabel } from "../hooks.js";
import { validateMode } from "../modes.js";
import { alongside } from "../pending.js";
import type { MiddlewareOptions } from "../types.js";
import { createEnforcer, replyText, type Check } from "./enforce.js";
import { abortUpstream, linkUpstream } from "./upstream.js";

interface VercelContentPart {
  type?: string;
  text?: string;
  toolCallId?: string;
  toolName?: string;
  args?: unknown;
  output?: unknown;
  result?: unknown;
}

interface VercelPromptMessage {
  role: string;
  content: string | ReadonlyArray<VercelContentPart | string>;
}

interface VercelToolCall {
  toolCallType?: string;
  toolCallId?: string;
  toolName?: string;
  args?: unknown;
  input?: unknown;
}

interface VercelGenerateResult {
  text?: string;
  toolCalls?: ReadonlyArray<VercelToolCall>;
  /** AI SDK 5 and 6 return generated text and tool calls as ordered content parts. */
  content?: ReadonlyArray<VercelContentPart & VercelToolCall>;
}

interface WrappedModel {
  readonly specificationVersion?: string;
}

interface WrapGenerateArgs<TResult extends VercelGenerateResult & Record<string, unknown>> {
  params: { prompt?: ReadonlyArray<VercelPromptMessage> } & Record<string, unknown>;
  doGenerate: () => PromiseLike<TResult>;
  model?: WrappedModel;
}

interface WrapStreamArgs<
  TResult extends { stream: ReadableStream<unknown> } & Record<string, unknown>,
> {
  params: { prompt?: ReadonlyArray<VercelPromptMessage> } & Record<string, unknown>;
  doStream: () => PromiseLike<TResult>;
  model?: WrappedModel;
}

interface StreamPart {
  type?: string;
  textDelta?: string;
  delta?: string;
}

const MAX_HELD_OUTPUT_BYTES = 1_048_576;
const REPLY_TEXT_ID = "silmaril-firewall-reply";

function stringifyToolValue(value: unknown): string {
  if (value === null || value === undefined) {
    return "";
  }
  if (typeof value === "string") {
    return value;
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function extractContentText(content: VercelPromptMessage["content"]): string {
  if (typeof content === "string") {
    return content;
  }
  const parts: string[] = [];
  for (const block of content) {
    if (typeof block === "string") {
      parts.push(block);
    } else if (block && block.type === "text") {
      parts.push(block.text ?? "");
    }
  }
  return parts.join(" ");
}

function iterateToolResultParts(
  message: VercelPromptMessage,
): Array<{ text: string; toolName: string | undefined; toolCallId: string | undefined }> {
  if (typeof message.content === "string") {
    return [];
  }
  const out: Array<{ text: string; toolName: string | undefined; toolCallId: string | undefined }> = [];
  for (const part of message.content) {
    if (typeof part === "string") {
      continue;
    }
    if (part.type === "tool-result") {
      const text = stringifyToolResult(part.result !== undefined ? part.result : part.output);
      if (text.trim()) {
        out.push({ text, toolName: part.toolName, toolCallId: part.toolCallId });
      }
    }
  }
  return out;
}

function stringifyToolResult(value: unknown): string {
  if (!isRecord(value)) {
    return stringifyToolValue(value);
  }
  if ((value.type === "text" || value.type === "error-text") && typeof value.value === "string") {
    return value.value;
  }
  if ((value.type === "json" || value.type === "error-json") && value.value !== undefined) {
    return stringifyToolValue(value.value);
  }
  if (value.type === "content" && Array.isArray(value.value)) {
    return value.value
      .map((part) => (isRecord(part) && part.type === "text" && typeof part.text === "string" ? part.text : ""))
      .filter((text) => text.length > 0)
      .join(" ");
  }
  return stringifyToolValue(value);
}

function findLastUserMessage(
  messages: ReadonlyArray<VercelPromptMessage>,
): VercelPromptMessage | undefined {
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i]!;
    if (msg.role.toLowerCase() === "user") {
      return msg;
    }
  }
  return undefined;
}

/** The finish reason and empty usage of a reply no model produced, in the model's specification version. */
function replyEnding(model: WrappedModel | undefined): { finishReason: unknown; usage: unknown } {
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

function replyStream(model: WrappedModel | undefined, text: string): ReadableStream<unknown> {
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

function stopped(finishReason: unknown): unknown {
  return isRecord(finishReason) ? { ...finishReason, unified: "stop" } : "stop";
}

/** The model's result with a handler's reply in place of its text or, for a tool call, of its whole turn. */
function withReply<TResult extends VercelGenerateResult & Record<string, unknown>>(
  result: TResult,
  text: string,
  check: Check,
): TResult {
  const dropsToolCalls = check.hook === HookLabel.TOOL_CALL;
  const kept = (result.content ?? []).filter(
    (part) => part?.type !== "text" && !(dropsToolCalls && part?.type === "tool-call"),
  );
  return {
    ...result,
    ...(Array.isArray(result.content) ? { content: [{ type: "text", text }, ...kept] } : { text }),
    ...(dropsToolCalls && Array.isArray(result.toolCalls) ? { toolCalls: [] } : {}),
    ...(dropsToolCalls ? { finishReason: stopped(result.finishReason) } : {}),
  };
}

/** Held stream parts with a handler's reply as their only text. */
function withReplyText(held: readonly unknown[], text: string): unknown[] {
  let replied = false;
  return held.flatMap((chunk) => {
    const part = chunk as StreamPart;
    if (part?.type !== "text-delta") {
      return [chunk];
    }
    if (replied) {
      return [];
    }
    replied = true;
    return [{ ...part, ...(part.textDelta === undefined ? { delta: text } : { textDelta: text }) }];
  });
}

function promptChecks(prompt: ReadonlyArray<VercelPromptMessage>): Check[] {
  const last = prompt[prompt.length - 1];
  if (last === undefined) {
    return [];
  }
  // If the newest message is a tool result (typical mid-flow in a
  // tool-calling loop), classify each tool-result part individually with
  // tool_response + toolName. No manual wiring from the caller — the
  // toolName is read directly from the Vercel content part.
  if (last.role.toLowerCase() === "tool") {
    return iterateToolResultParts(last).map((part) => ({ ...part, hook: HookLabel.TOOL_RESPONSE }));
  }
  // Otherwise, fall back to scanning the most recent user message.
  // Covers: [user], [system, user], [user, assistant(text), user], etc.
  const lastUser = findLastUserMessage(prompt);
  const text = lastUser === undefined ? "" : extractContentText(lastUser.content).trim();
  return text ? [{ text, hook: HookLabel.USER_INPUT }] : [];
}

function resultChecks(result: VercelGenerateResult, scanOutput: boolean, scanToolCalls: boolean): Check[] {
  const content = Array.isArray(result.content) ? result.content : [];
  const text = typeof result.text === "string"
    ? result.text
    : content.filter((part) => part?.type === "text").map((part) => part.text ?? "").join("");
  const checks: Check[] = scanOutput && text.length > 0 ? [{ text, hook: HookLabel.LLM_OUTPUT }] : [];
  if (!scanToolCalls) {
    return checks;
  }
  const toolCalls = Array.isArray(result.toolCalls)
    ? result.toolCalls
    : content.filter((part) => part?.type === "tool-call");
  for (const call of toolCalls) {
    if (!call || typeof call !== "object") {
      continue;
    }
    const toolInput = call.args !== undefined ? call.args : call.input;
    checks.push({
      text: typeof toolInput === "string" ? toolInput : stringifyToolValue(toolInput),
      hook: HookLabel.TOOL_CALL,
      toolName: typeof call.toolName === "string" ? call.toolName : undefined,
      toolCallId: typeof call.toolCallId === "string" ? call.toolCallId : undefined,
      toolInput,
    });
  }
  return checks;
}

export interface FirewallMiddleware {
  readonly specificationVersion: "v3";
  readonly middlewareVersion: "v2";
  /** Gives the model call a signal the middleware aborts when a parallel input check fails. */
  transformParams: <TParams extends { readonly abortSignal?: AbortSignal }>(
    args: { params: TParams },
  ) => Promise<TParams>;
  wrapGenerate: <TResult extends VercelGenerateResult & Record<string, unknown>>(
    args: WrapGenerateArgs<TResult>,
  ) => Promise<TResult>;
  wrapStream: <TResult extends { stream: ReadableStream<unknown> } & Record<string, unknown>>(
    args: WrapStreamArgs<TResult>,
  ) => Promise<TResult>;
}

export function createMiddleware(
  firewall: Firewall,
  options: MiddlewareOptions = {},
): FirewallMiddleware {
  const scanInput = options.scanInput ?? true;
  const scanOutput = options.scanOutput ?? true;
  const parallel = options.parallel ?? false;
  const requestedMode = validateMode(options.mode) ?? (
    options.shadowMode === undefined
      ? firewall.mode
      : options.shadowMode ? "shadow" : "block"
  );
  const background = (requestedMode === "shadow" || requestedMode === "warn") && options.failOpen !== false;
  firewall.rules(undefined, options.outcomes);
  const enforce = createEnforcer(firewall, options, { mode: requestedMode, background, parallel });
  const holdsOutput = !background && firewall.rules(HookLabel.LLM_OUTPUT, options.outcomes).size > 0;

  const guarded = async <T>(
    params: { prompt?: ReadonlyArray<VercelPromptMessage>; abortSignal?: AbortSignal },
    run: () => PromiseLike<T>,
    respond: (content: unknown) => T,
    discard?: (result: T) => void,
  ): Promise<T> => {
    if (!scanInput) {
      return run();
    }
    const decide = (proceed: () => Promise<T>): Promise<T> => enforce(
      promptChecks(params.prompt ?? []), proceed, respond, params.abortSignal,
    );
    return parallel
      ? alongside(decide, run, discard, (reason) => abortUpstream(params, reason))
      : decide(async () => run());
  };

  return {
    specificationVersion: "v3",
    middlewareVersion: "v2",

    async transformParams({ params }) {
      return linkUpstream(params);
    },

    async wrapGenerate<TResult extends VercelGenerateResult & Record<string, unknown>>({
      params,
      doGenerate,
      model,
    }: WrapGenerateArgs<TResult>): Promise<TResult> {
      let generated = false;
      const result = await guarded(
        params,
        async () => {
          const result = await doGenerate();
          generated = true;
          return result;
        },
        (content) => ({
          content: [{ type: "text", text: replyText(content) }],
          ...replyEnding(model),
          warnings: [],
        }) as unknown as TResult,
      );
      if (!generated) {
        return result;
      }
      return enforce(
        resultChecks(result, scanOutput, options.scanToolCalls ?? false),
        async () => result,
        (content, check) => withReply(result, replyText(content), check),
        params.abortSignal as AbortSignal | undefined,
      );
    },

    async wrapStream<TResult extends { stream: ReadableStream<unknown> } & Record<string, unknown>>({
      params,
      doStream,
      model,
    }: WrapStreamArgs<TResult>): Promise<TResult> {
      let streamed = false;
      const started = await guarded(
        params,
        async () => {
          const started = await doStream();
          streamed = true;
          return started;
        },
        (content) => ({ stream: replyStream(model, replyText(content)) }) as unknown as TResult,
        (started) => {
          void started.stream.cancel().catch(() => undefined);
        },
      );
      if (!scanOutput || !streamed) {
        return started;
      }
      const { stream, ...rest } = started;

      let buffered = "";
      let heldBytes = 0;
      let held: unknown[] | undefined;
      const transformed = stream.pipeThrough(
        new TransformStream<unknown, unknown>({
          transform(chunk, controller): void {
            const part = chunk as StreamPart;
            if (part && part.type === "text-delta") {
              const delta = part.textDelta ?? part.delta ?? "";
              buffered += delta;
              if (holdsOutput) {
                held ??= [];
                heldBytes += delta.length;
              }
            }
            if (held === undefined) {
              controller.enqueue(chunk);
              return;
            }
            if (heldBytes > MAX_HELD_OUTPUT_BYTES) {
              throw new Error(`Firewall: model output held for its verdict exceeded ${MAX_HELD_OUTPUT_BYTES} characters`);
            }
            held.push(chunk);
          },
          async flush(controller): Promise<void> {
            const release = held ?? [];
            if (!buffered.trim()) {
              release.forEach((chunk) => controller.enqueue(chunk));
              return;
            }
            try {
              const parts = await enforce(
                [{ text: buffered, hook: HookLabel.LLM_OUTPUT }],
                async () => release,
                (content) => withReplyText(release, replyText(content)),
                params.abortSignal as AbortSignal | undefined,
              );
              parts.forEach((chunk) => controller.enqueue(chunk));
            } catch (err) {
              if (err instanceof FirewallBlockedException) {
                controller.enqueue({ type: "error", error: err });
                return;
              }
              throw err;
            }
          },
        }),
      );
      return { stream: transformed, ...rest } as unknown as TResult;
    },
  };
}
