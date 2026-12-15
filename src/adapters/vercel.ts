// Copyright (c) 2024-2025 Silmaril Security Inc. All rights reserved.
// PROPRIETARY AND CONFIDENTIAL

import type { Firewall } from "../firewall.js";
import { FirewallBlockedException } from "../exceptions.js";
import { HookLabel } from "../hooks.js";
import { validateMode } from "../modes.js";
import { alongside, reportBackground } from "../pending.js";
import type { BlockResult, MiddlewareOptions } from "../types.js";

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
}

interface WrapStreamArgs<
  TResult extends { stream: ReadableStream<unknown> } & Record<string, unknown>,
> {
  params: VercelCallParams;
  doStream: () => PromiseLike<TResult>;
}

interface StreamPart {
  type?: string;
  textDelta?: string;
  delta?: string;
}

interface VercelStepContext {
  toolName: string | undefined;
  toolCallId: string | undefined;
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

export interface FirewallMiddleware {
  readonly specificationVersion: "v3";
  readonly middlewareVersion: "v2";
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

  const classifyOrBlock = async (
    text: string,
    hook: HookLabel,
    context: VercelStepContext = { toolName: undefined, toolCallId: undefined },
    signal?: AbortSignal,
  ): Promise<void> => {
    if (!text.trim()) {
      return;
    }
    const { toolName } = context;
    const request = {
      hook,
      ...(toolName !== undefined ? { toolName } : {}),
      ...(requestedMode !== undefined ? { mode: requestedMode } : {}),
    };
    if (background) {
      void firewall.observe(text, request).then((result) => {
        if (result !== undefined) report(result, text, hook, context);
      }).catch((error: unknown) => reportBackground("onClassify callback threw", error));
      return;
    }
    const classify = (): Promise<BlockResult> =>
      firewall.classify(text, { ...request, ...(signal === undefined ? {} : { signal }) });
    const result = await (parallel ? firewall.pending.submit(classify, undefined, signal) : classify());
    signal?.throwIfAborted();
    report(result, text, hook, context);
    signal?.throwIfAborted();
  };

  const report = (result: BlockResult, text: string, hook: HookLabel, context: VercelStepContext): void => {
    const { toolName, toolCallId } = context;
    const blocked = result.action !== "allow";
    const effectiveMode = requestedMode ?? result.mode ?? "block";
    const commonEventFields = {
      hook,
      ...(toolName !== undefined ? { toolName } : {}),
      ...(toolCallId !== undefined ? { toolCallId } : {}),
      text,
      result,
    };
    options.onClassify?.({
      ...commonEventFields,
      blocked,
      mode: effectiveMode,
      shadowMode: effectiveMode === "shadow",
    });
    if (!blocked || effectiveMode !== "block") {
      return;
    }

    const err = new FirewallBlockedException({
      promptText: text,
      hook,
      ...(toolName !== undefined ? { toolName } : {}),
      ...(toolCallId !== undefined ? { toolCallId } : {}),
      result,
    });
    options.onBlocked?.(err);
    throw err;
  };

  const scanPrompt = async (
    prompt: ReadonlyArray<VercelPromptMessage>,
    signal?: AbortSignal,
  ): Promise<void> => {
    if (prompt.length === 0) {
      return;
    }
    const last = prompt[prompt.length - 1]!;
    const role = last.role.toLowerCase();

    // If the newest message is a tool result (typical mid-flow in a
    // tool-calling loop), classify each tool-result part individually with
    // tool_response + toolName. No manual wiring from the caller — the
    // toolName is read directly from the Vercel content part.
    if (role === "tool") {
      for (const { text, toolName, toolCallId } of iterateToolResultParts(last)) {
        await classifyOrBlock(text, HookLabel.TOOL_RESPONSE, { toolName, toolCallId }, signal);
      }
      return;
    }

    // Otherwise, fall back to scanning the most recent user message.
    // Covers: [user], [system, user], [user, assistant(text), user], etc.
    const lastUser = findLastUserMessage(prompt);
    if (!lastUser) {
      return;
    }
    const text = extractContentText(lastUser.content).trim();
    if (!text) {
      return;
    }
    await classifyOrBlock(text, HookLabel.USER_INPUT, undefined, signal);
  };

  const scanGenerateResult = async (result: VercelGenerateResult, signal?: AbortSignal): Promise<void> => {
    const content = Array.isArray(result.content) ? result.content : [];
    const text = typeof result.text === "string"
      ? result.text
      : content.filter((part) => part?.type === "text").map((part) => part.text ?? "").join("");
    if (scanOutput && text.length > 0) {
      await classifyOrBlock(text, HookLabel.LLM_OUTPUT, undefined, signal);
    }
    const toolCalls = Array.isArray(result.toolCalls)
      ? result.toolCalls
      : content.filter((part) => part?.type === "tool-call");
    if (options.scanToolCalls) {
      for (const call of toolCalls) {
        if (!call || typeof call !== "object") {
          continue;
        }
        const toolInput = call.args !== undefined ? call.args : call.input;
        const args =
          typeof toolInput === "string" ? toolInput : stringifyToolValue(toolInput);
        const toolName = typeof call.toolName === "string" ? call.toolName : undefined;
        const toolCallId = typeof call.toolCallId === "string" ? call.toolCallId : undefined;
        if (args.trim()) {
          await classifyOrBlock(args, HookLabel.TOOL_CALL, { toolName, toolCallId }, signal);
        }
      }
    }
  };

  const guarded = async <T>(
    { prompt = [], abortSignal }: VercelCallParams,
    run: () => PromiseLike<T>,
    discard?: (result: T) => void,
  ): Promise<T> => {
    const start = (): PromiseLike<T> => {
      abortSignal?.throwIfAborted();
      return run();
    };
    if (scanInput) {
      abortSignal?.throwIfAborted();
      if (parallel) {
        return alongside(scanPrompt(prompt, abortSignal), start, discard);
      }
      await scanPrompt(prompt, abortSignal);
    }
    return start();
  };

  return {
    specificationVersion: "v3",
    middlewareVersion: "v2",

    async wrapGenerate<TResult extends VercelGenerateResult & Record<string, unknown>>({
      params,
      doGenerate,
    }: WrapGenerateArgs<TResult>): Promise<TResult> {
      const result = await guarded(params, doGenerate);
      params.abortSignal?.throwIfAborted();
      await scanGenerateResult(result, params.abortSignal);
      params.abortSignal?.throwIfAborted();
      return result;
    },

    async wrapStream<TResult extends { stream: ReadableStream<unknown> } & Record<string, unknown>>({
      params,
      doStream,
    }: WrapStreamArgs<TResult>): Promise<TResult> {
      const { stream, ...rest } = await guarded(params, doStream, (started) => {
        void started.stream.cancel().catch(() => undefined);
      });
      if (params.abortSignal?.aborted) {
        void stream.cancel().catch(() => undefined);
        params.abortSignal.throwIfAborted();
      }
      if (!scanOutput) {
        return { stream, ...rest } as unknown as TResult;
      }

      let buffered = "";
      const transformed = stream.pipeThrough(
        new TransformStream<unknown, unknown>({
          transform(chunk, controller): void {
            const part = chunk as StreamPart;
            if (part && part.type === "text-delta") {
              const delta = part.textDelta ?? part.delta ?? "";
              buffered += delta;
            }
            controller.enqueue(chunk);
          },
          async flush(controller): Promise<void> {
            if (!buffered.trim()) {
              return;
            }
            try {
              await classifyOrBlock(buffered, HookLabel.LLM_OUTPUT, undefined, params.abortSignal);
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
