// Copyright (c) 2024-2025 Silmaril Security Inc. All rights reserved.
// PROPRIETARY AND CONFIDENTIAL

import type { Firewall } from "../firewall.js";
import { FirewallBlockedException } from "../exceptions.js";
import { HookLabel } from "../hooks.js";
import { validateMode } from "../modes.js";
import { alongside } from "../pending.js";
import { withOutcomeSnapshot } from "../rules.js";
import type { MiddlewareOptions } from "../types.js";
import {
  createEnforcer,
  encodedLength,
  repliedTurn,
  replyEnding,
  replyStream,
  replyText,
  toolInputOf,
  withReply,
  type Check,
  type WrappedModel,
} from "./enforce.js";
import { abortUpstream, linkedCall, linkedStream, linkUpstream } from "./upstream.js";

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

interface VercelCallParams extends Record<string, unknown> {
  prompt?: ReadonlyArray<VercelPromptMessage>;
  abortSignal?: AbortSignal;
}

interface WrapGenerateArgs<TResult extends VercelGenerateResult & Record<string, unknown>> {
  params: VercelCallParams;
  doGenerate: () => PromiseLike<TResult>;
  model?: WrappedModel;
}

interface WrapStreamArgs<
  TResult extends { stream: ReadableStream<unknown> } & Record<string, unknown>,
> {
  params: VercelCallParams;
  doStream: () => PromiseLike<TResult>;
  model?: WrappedModel;
}

interface StreamPart {
  type?: string;
  id?: string;
  textDelta?: string;
  delta?: string;
}

const MAX_HELD_OUTPUT_BYTES = 32 * 1_048_576;
const HELD_PART_OVERHEAD_BYTES = 64;
const CIRCULAR_PART_BYTES = 1024;

/**
 * The bytes a held stream part is counted as: its JSON, binary data by length,
 * and a fixed overhead. A part with a circular reference, which JSON cannot
 * hold, is counted at a fixed size so it still reaches the caller.
 */
function heldPartSize(part: unknown): number {
  let binary = 0;
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(part, (_key, value: unknown) => {
      if (ArrayBuffer.isView(value)) {
        binary += value.byteLength;
        return undefined;
      }
      return typeof value === "bigint" ? value.toString() : value;
    });
  } catch (error) {
    if (!(error instanceof TypeError)) throw error;
    return CIRCULAR_PART_BYTES;
  }
  return HELD_PART_OVERHEAD_BYTES + binary + (serialized === undefined ? 0 : encodedLength(serialized));
}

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
      toolInput: toolInputOf(toolInput),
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
  middlewareOptions: MiddlewareOptions = {},
): FirewallMiddleware {
  const options = withOutcomeSnapshot(middlewareOptions);
  const scanInput = options.scanInput ?? true;
  const scanOutput = options.scanOutput ?? true;
  const parallel = options.parallel ?? false;
  const requestedMode = validateMode(options.mode) ?? (
    options.shadowMode === undefined
      ? firewall.mode
      : options.shadowMode ? "shadow" : "block"
  );
  const background = (requestedMode === "shadow" || requestedMode === "warn") && options.failOpen !== false;
  firewall.declaredRules(options.outcomes);
  const enforce = createEnforcer(firewall, options, { mode: requestedMode, background, parallel, cancellable: true });
  const holdsOutput = (requestedMode === undefined || requestedMode === "block")
    && firewall.rules(HookLabel.LLM_OUTPUT, options.outcomes).size > 0;

  const guarded = async <T>(
    params: VercelCallParams,
    run: () => PromiseLike<T>,
    respond: (content: unknown) => T,
    discard?: (result: T) => void,
  ): Promise<T> => {
    const start = (): PromiseLike<T> => {
      params.abortSignal?.throwIfAborted();
      return run();
    };
    if (!scanInput) {
      return start();
    }
    params.abortSignal?.throwIfAborted();
    return alongside(
      (join, decided) => enforce(promptChecks(params.prompt ?? []), join, respond, params.abortSignal, decided),
      start,
      parallel,
      discard,
      (reason) => abortUpstream(params, reason),
    );
  };

  const middleware: FirewallMiddleware = {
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
      let generated: TResult | undefined;
      const result = await guarded(
        params,
        async () => {
          generated = await doGenerate();
          return generated;
        },
        (content) => ({
          content: [{ type: "text", text: replyText(content) }],
          ...replyEnding(model),
          warnings: [],
        }) as unknown as TResult,
      );
      if (result !== generated) {
        return result;
      }
      params.abortSignal?.throwIfAborted();
      const checked = await enforce(
        resultChecks(result, scanOutput, options.scanToolCalls ?? false),
        async () => result,
        (content) => withReply(result, replyText(content)),
        params.abortSignal,
      );
      params.abortSignal?.throwIfAborted();
      return checked;
    },

    async wrapStream<TResult extends { stream: ReadableStream<unknown> } & Record<string, unknown>>({
      params,
      doStream,
      model,
    }: WrapStreamArgs<TResult>): Promise<TResult> {
      let streamed: TResult | undefined;
      const started = await guarded(
        params,
        async () => {
          streamed = await doStream();
          return streamed;
        },
        (content) => ({ stream: replyStream(model, replyText(content)) }) as unknown as TResult,
        (discarded) => {
          void discarded.stream.cancel().catch(() => undefined);
        },
      );
      if (started !== streamed) {
        return started;
      }
      if (params.abortSignal?.aborted) {
        void started.stream.cancel().catch(() => undefined);
        params.abortSignal.throwIfAborted();
      }
      if (!scanOutput) {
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
              buffered += part.textDelta ?? part.delta ?? "";
              if (holdsOutput) {
                held ??= [];
              }
            }
            if (held === undefined) {
              controller.enqueue(chunk);
              return;
            }
            heldBytes += heldPartSize(chunk);
            if (heldBytes > MAX_HELD_OUTPUT_BYTES) {
              throw new Error(
                `Firewall: stream parts held for the output verdict exceeded ${MAX_HELD_OUTPUT_BYTES} bytes`,
              );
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
              const parts = await enforce<readonly unknown[]>(
                [{ text: buffered, hook: HookLabel.LLM_OUTPUT }],
                async () => release,
                (content) => release.flatMap(repliedTurn(replyText(content))),
                params.abortSignal,
              );
              parts.forEach((chunk) => controller.enqueue(chunk));
            } catch (err) {
              if (err instanceof FirewallBlockedException) {
                const unstarted = new Set(release.flatMap((chunk) => {
                  const part = chunk as StreamPart;
                  return part?.type === "text-start" ? [part.id] : [];
                }));
                for (const chunk of release) {
                  const part = chunk as StreamPart;
                  if (part?.type === "finish" || (part?.type === "text-end" && !unstarted.has(part.id))) {
                    controller.enqueue(chunk);
                  }
                }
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
  return {
    ...middleware,
    wrapGenerate: (args) => linkedCall(args.params, () => middleware.wrapGenerate(args)),
    wrapStream: (args) => linkedStream(args.params, () => middleware.wrapStream(args)),
  };
}
