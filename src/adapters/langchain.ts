// Copyright (c) 2024-2025 Silmaril Security Inc. All rights reserved.
// PROPRIETARY AND CONFIDENTIAL

import type {
  Runnable,
  RunnableBatchOptions,
  RunnableBinding as RunnableBindingType,
  RunnableConfig,
} from "@langchain/core/runnables";
import type { Serialized } from "@langchain/core/load/serializable";
import type { BaseTracer as BaseTracerType, Run } from "@langchain/core/tracers/base";
import type { BaseCallbackHandler } from "@langchain/core/callbacks/base";

import type { Firewall } from "../firewall.js";
import {
  FirewallBlockedException,
  FirewallMiddlewareError,
  isOutcomesCompatibilityError,
  isReviewCompatibilityError,
} from "../exceptions.js";
import {
  FIREWALL_HOOK_TO_LABEL,
  FirewallHook,
  HookLabel,
  resolveHooks,
} from "../hooks.js";
import type {
  BlockResult,
  ClassifyEvent,
  ClassifyOptions,
  LangChainAdapterOptions,
} from "../types.js";
import { validateMode } from "../modes.js";
import { Deferred, conversationId, decision } from "../pending.js";
import { withOutcomeSnapshot } from "../rules.js";
import { replyText, toolInputOf } from "./enforce.js";
import {
  extractTextFromDocuments,
  extractTextFromLLMResult,
  extractTextFromPrompts,
  extractTextFromToolInput,
} from "../utils/extract.js";

import { rejectConversationOptions, RunThreadIdentity, validThreadId } from "./thread-identity.js";
import { verdictKey, type KeyedMessage } from "../verdicts.js";

/**
 * Carries a handler's replacement result from a callback to the protected
 * runnable that returns it. Wherever nothing can return it, it is the block
 * the outcome would have been.
 */
class OutcomeReply extends FirewallBlockedException {
  constructor(blocked: FirewallBlockedException, readonly content: unknown, readonly answerer: unknown) {
    super({
      promptText: blocked.promptText,
      ...(blocked.runId === undefined ? {} : { runId: blocked.runId }),
      ...(blocked.hook === undefined ? {} : { hook: blocked.hook }),
      ...(blocked.toolName === undefined ? {} : { toolName: blocked.toolName }),
      ...(blocked.result === undefined ? {} : { result: blocked.result }),
    });
    Object.setPrototypeOf(this, OutcomeReply.prototype);
    this.message = `${blocked.message}; an outcome handler supplied a reply`;
  }
}

function toolOutputText(output: unknown): string {
  const message = output as { content?: unknown; _getType?: unknown } | null;
  return typeof message === "object" && message !== null && typeof message._getType === "function"
    ? extractMessageText(message.content as LangChainDucktypedMessage["content"])
    : String(output);
}

const handlerCleanups = new WeakMap<object, () => void>();
const handlerHolds = new WeakMap<object, Deferred>();
const HOLD = "invocation";
const MAX_WITHHELD_CHUNKS = 1024;

const USER_ROLES: ReadonlySet<string> = new Set(["human", "user"]);
const DEFERRED_LABELS: ReadonlySet<HookLabel> = new Set([
  HookLabel.USER_INPUT,
  HookLabel.TOOL_RESPONSE,
]);

interface LangChainDucktypedMessage extends KeyedMessage {
  role?: string;
  type?: string;
  getType?: () => string;
  _getType?: () => string;
  content?: string | ReadonlyArray<string | { type?: string; text?: string }>;
}

function getMessageRole(message: LangChainDucktypedMessage): string {
  if (typeof message.role === "string") {
    return message.role.toLowerCase();
  }
  if (typeof message.type === "string") {
    return message.type.toLowerCase();
  }
  const legacyType = message.getType?.() ?? message._getType?.();
  return typeof legacyType === "string" ? legacyType.toLowerCase() : "";
}

function extractMessageText(content: LangChainDucktypedMessage["content"]): string {
  if (content === undefined) {
    return "";
  }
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

function findLastUserMessage(
  messages: ReadonlyArray<LangChainDucktypedMessage>,
): LangChainDucktypedMessage | undefined {
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i]!;
    if (USER_ROLES.has(getMessageRole(msg))) {
      return msg;
    }
  }
  return undefined;
}

export async function createLangChainHandler(
  firewall: Firewall,
  options: LangChainAdapterOptions = {},
): Promise<BaseCallbackHandler> {
  return buildLangChainHandler(firewall, withOutcomeSnapshot(options));
}

async function buildLangChainHandler(
  firewall: Firewall, options: LangChainAdapterOptions,
  boundIdentity?: { threadId: string | undefined; signal?: AbortSignal | undefined },
  hold?: Deferred,
  native = false,
): Promise<BaseCallbackHandler> {
  rejectConversationOptions(options);
  const { ensureConfig } = await import("@langchain/core/runnables");
  const threads = new RunThreadIdentity(boundIdentity, () => ensureConfig());
  const { BaseTracer } = await import("@langchain/core/tracers/base");
  const deferred = new Deferred();
  const dropScope = (runId: string): void => {
    if (threads.root(runId) === runId) {
      deferred.drop(runId);
    }
  };
  const toolNames = new Map<string, string>();
  const MAX_TOOL_NAMES = 4096;
  let finishRun = (runId: string): void => {
    dropScope(runId);
    threads.finish(runId);
  };

  const enabledHooks = resolveHooks(options.hooks);
  // includeSystem remains inert for the user-only chat-model scan.
  // includeTool still controls the explicit tool start and end callbacks.
  const includeTool = options.includeTool ?? true;
  const failOpen = options.failOpen ?? true;
  const logger =
    options.logger ??
    ((message: string, error: unknown): void => {
      // eslint-disable-next-line no-console
      console.warn(`silmaril.firewall: ${message}`, error);
    });
  const requestedMode = validateMode(options.mode) ?? (
    options.shadowMode === undefined
      ? firewall.mode
      : options.shadowMode ? "shadow" : "block"
  );
  const onClassify = options.onClassify;

  const fireOnClassify = (event: ClassifyEvent): void => {
    if (!onClassify) {
      return;
    }
    try {
      void Promise.resolve(onClassify(event)).catch((err: unknown) => {
        logger("onClassify callback threw", err);
      });
    } catch (err) {
      logger("onClassify callback threw", err);
    }
  };

  const parallel = options.parallel ?? false;
  const background = (requestedMode === "shadow" || requestedMode === "warn") && failOpen;
  const outcomesKey = firewall.outcomesHash(
    FIREWALL_HOOK_TO_LABEL[FirewallHook.CHAT_MODEL_START], options.outcomes,
  );
  outcomesKey.catch(() => undefined);

  const notify = (
    result: BlockResult,
    text: string,
    hookLabel: HookLabel,
    runId: string,
    toolName?: string,
  ): void => {
    const effectiveMode = requestedMode ?? result.mode ?? "block";
    fireOnClassify({
      hook: hookLabel,
      ...(toolName !== undefined ? { toolName } : {}),
      runId,
      text,
      result,
      blocked: result.action !== "allow",
      mode: effectiveMode,
      shadowMode: effectiveMode === "shadow",
    });
  };

  const report = async (
    result: BlockResult,
    text: string,
    hookLabel: HookLabel,
    runId: string,
    request: ClassifyOptions,
    answers: boolean,
    toolName?: string,
    toolInput?: unknown,
  ): Promise<boolean> => {
    notify(result, text, hookLabel, runId, toolName);
    const blocked = (): FirewallBlockedException => new FirewallBlockedException({
      promptText: text,
      runId,
      hook: hookLabel,
      ...(toolName !== undefined ? { toolName } : {}),
      result,
    });
    const returned = await firewall.enforce<unknown>({
      result,
      text,
      hook: hookLabel,
      ...(toolName !== undefined ? { toolName } : {}),
      ...(toolInput !== undefined ? { toolInput } : {}),
      ...(request.metadata !== undefined ? { metadata: request.metadata } : {}),
      signal: boundIdentity?.signal ?? new AbortController().signal,
      outcomes: options.outcomes,
      block: () => {
        throw blocked();
      },
      respond: (content: unknown) => {
        if (!answers) throw blocked();
        return new OutcomeReply(blocked(), content, handler);
      },
    }, async () => undefined);
    if (returned instanceof OutcomeReply) {
      throw returned;
    }
    if (returned !== undefined) {
      throw answers ? new OutcomeReply(blocked(), returned, handler) : blocked();
    }
    return result.action === "allow" || (requestedMode ?? result.mode ?? "block") !== "block";
  };

  const classifyEvent = async (
    text: string,
    hookLabel: HookLabel,
    runId: string,
    request: ClassifyOptions,
    toolName: string | undefined,
    queue: (call: () => Promise<BlockResult>) => Promise<BlockResult>,
    answers: boolean,
    toolInput?: unknown,
  ): Promise<boolean> => {
    let result: BlockResult;
    try {
      result = await queue(() => firewall.classify(text, request));
    } catch (err) {
      request.signal?.throwIfAborted();
      if (isReviewCompatibilityError(err) || isOutcomesCompatibilityError(err)) {
        throw err;
      }
      if (!failOpen) {
        throw err;
      }
      logger("classification failed, allowing prompt through", err);
      return false;
    }
    return report(result, text, hookLabel, runId, request, answers, toolName, toolInput);
  };

  const settle = (runId: string): Promise<void> => deferred.join(threads.root(runId));

  const holdModelStart = (): (() => void) => {
    let started = (): void => undefined;
    hold?.add(HOLD, new Promise<void>((resolve) => { started = resolve; }));
    return started;
  };

  const settleRoot = async (runId: string): Promise<void> => {
    if (threads.root(runId) === runId) {
      await settle(runId);
    }
  };

  const checkLanded = (runId: string): void => {
    try {
      deferred.check(threads.root(runId));
    } catch (error) {
      finishRun(runId);
      throw error;
    }
  };

  const classify = async (
    text: string, hook: HookLabel, runId: string, toolName?: string, onAllowed?: () => void, toolInput?: unknown,
  ): Promise<void> => {
    const answers = hold !== undefined && (native || threads.root(runId) === runId);
    const signal = background ? undefined : boundIdentity?.signal ?? ensureConfig().signal;
    const request: ClassifyOptions = {
      hook,
      ...(signal === undefined ? {} : { signal }),
      metadata: {
        langgraph: { run_id: runId },
        ...(threads.get(runId) === undefined ? {} : { conversationId: threads.get(runId) }),
      },
      ...(requestedMode !== undefined ? { mode: requestedMode } : {}),
      ...(toolName !== undefined ? { toolName } : {}),
      ...(options.outcomes !== undefined ? { outcomes: options.outcomes } : {}),
    };
    const conversation = conversationId(request.metadata);
    const check = async (
      queue: (call: () => Promise<BlockResult>) => Promise<BlockResult> = (call) => call(),
    ): Promise<void> => {
      if (await classifyEvent(text, hook, runId, request, toolName, queue, answers, toolInput)) onAllowed?.();
    };
    const queued = (call: () => Promise<BlockResult>): Promise<BlockResult> =>
      firewall.pending.submit(call, conversation, signal);
    try {
      if (background) {
        void firewall.observe(text, request).then((result) => {
          if (result !== undefined) {
            notify(result, text, hook, runId, toolName);
            onAllowed?.();
          }
        });
      } else if (!parallel) {
        await check();
      } else if (DEFERRED_LABELS.has(hook)) {
        const verdict = decision(() => check(queued));
        deferred.add(threads.root(runId), verdict);
        hold?.add(HOLD, verdict);
      } else {
        await settle(runId);
        await check(queued);
      }
    } catch (error) {
      finishRun(runId);
      throw error;
    }
  };

  function serialized(value: unknown, name: string): Serialized {
    if (value && typeof value === "object" && "id" in value && Array.isArray(value.id)) return value as Serialized;
    return { lc: 1, type: "not_implemented", id: [name] };
  }

  class SilmarilFirewallHandler extends BaseTracer {
    override name = "silmaril_firewall_handler";
    override raiseError = true;
    override awaitHandlers = true;

    // LangChain clears runnable context inside ordinary callbacks. Its synchronous
    // tracer pre-start hooks capture native config before that boundary. Runs are
    // memory-only and every terminal path discards both native tracer maps.
    protected override async persistRun(): Promise<void> {}
    protected override getRunById(runId?: string): Run | undefined {
      return runId === undefined ? undefined : this.runMap.get(runId);
    }

    // Only lifecycle identity is needed. Do not retain prompts, outputs, token
    // events, or completed children when upstream omits a cancellation callback.
    override _addRunToRunMap(run: Run) {
      return super._addRunToRunMap({ ...run, inputs: {}, extra: {}, serialized: {},
        tags: [], child_runs: [], events: [],
      });
    }
    protected override _addChildRun(): void {}
    protected override async _endTrace(run: Run): Promise<void> {
      try { await super._endTrace(run); } finally {
        run.inputs = {};
        delete run.outputs;
        delete run.error;
        run.extra = {};
        run.events = [];
        run.child_runs = [];
      }
    }
    override async handleText(): Promise<void> {}
    override async handleAgentAction(): Promise<void> {}
    override async handleAgentEnd(): Promise<void> {}
    override async handleLLMNewToken(_token: string, _idx: unknown, runId: string): Promise<Run> {
      if (hold === undefined) checkLanded(runId);
      return this.getRunById(runId) ?? this._createRunForLLMStart(serialized(undefined, "llm"), [], runId);
    }

    capture(runId: string, parentRunId?: string, metadata?: unknown): void {
      for (const id of threads.start(runId, parentRunId, metadata)) {
        deferred.drop(id);
        this.runMap.delete(id);
        this.runTreeMap?.delete(id);
      }
    }

    finishAll(): void {
      for (const id of [...this.runMap.keys()]) this.finishRun(id);
      deferred.clear();
      this.runTreeMap?.clear();
    }

    finishRun(runId: string): void {
      for (const id of threads.finish(runId)) {
        this.runMap.delete(id);
        this.runTreeMap?.delete(id);
      }
    }

    override _createRunForLLMStart(...args: Parameters<BaseTracerType["_createRunForLLMStart"]>) {
      this.capture(args[2], args[3], args[6]);
      return super._createRunForLLMStart(...args);
    }

    override _createRunForChatModelStart(...args: Parameters<BaseTracerType["_createRunForChatModelStart"]>) {
      this.capture(args[2], args[3], args[6]);
      return super._createRunForChatModelStart(...args);
    }

    override _createRunForChainStart(...args: Parameters<BaseTracerType["_createRunForChainStart"]>) {
      this.capture(args[2], args[3], args[5]);
      return super._createRunForChainStart(...args);
    }

    override _createRunForToolStart(...args: Parameters<BaseTracerType["_createRunForToolStart"]>) {
      this.capture(args[2], args[3], args[5]);
      return super._createRunForToolStart(...args);
    }

    override _createRunForRetrieverStart(...args: Parameters<BaseTracerType["_createRunForRetrieverStart"]>) {
      this.capture(args[2], args[3], args[5]);
      return super._createRunForRetrieverStart(...args);
    }

    override async handleChatModelStart(
      llm: unknown, messages: unknown, runId: string, parentRunId?: string,
      extraParams?: Record<string, unknown>, tags?: string[], metadata?: Record<string, unknown>,
    ): Promise<Run> {
      const started = holdModelStart();
      try {
        return await this.startChatModel(llm, messages, runId, parentRunId, extraParams, tags, metadata);
      } finally {
        started();
      }
    }

    private async startChatModel(
      llm: unknown, messages: unknown, runId: string, parentRunId?: string,
      extraParams?: Record<string, unknown>, tags?: string[], metadata?: Record<string, unknown>,
    ): Promise<Run> {
      const batches = messages as ReadonlyArray<ReadonlyArray<LangChainDucktypedMessage>>;
      const run = this.getRunById(runId) ?? this._createRunForChatModelStart(
        serialized(llm, "chat_model"), messages as Parameters<BaseTracerType["_createRunForChatModelStart"]>[1], runId,
        parentRunId, extraParams, tags, metadata,
      );
      if (enabledHooks.has(FirewallHook.CHAT_MODEL_START)) {
        const lastUser = findLastUserMessage(batches.flat());
        const text = lastUser ? extractMessageText(lastUser.content).trim() : "";
        const key = lastUser === undefined ? undefined : await verdictKey(lastUser, threads.get(runId), requestedMode, outcomesKey);
        if (text && firewall.verdicts.get(key) !== false) {
          await classify(text, FIREWALL_HOOK_TO_LABEL[FirewallHook.CHAT_MODEL_START], runId, undefined, () => {
            if (key !== undefined) firewall.verdicts.set(key, false);
          });
        }
      }
      return run;
    }

    override async handleLLMStart(
      llm: unknown, prompts: string[], runId: string, parentRunId?: string,
      extraParams?: Record<string, unknown>, tags?: string[], metadata?: Record<string, unknown>,
    ): Promise<Run> {
      const started = holdModelStart();
      try {
        const run = this.getRunById(runId) ?? this._createRunForLLMStart(
          serialized(llm, "llm"), prompts, runId, parentRunId, extraParams, tags, metadata,
        );
        if (enabledHooks.has(FirewallHook.LLM_START)) {
          const text = extractTextFromPrompts(prompts);
          if (text) await classify(text, FIREWALL_HOOK_TO_LABEL[FirewallHook.LLM_START], runId);
        }
        return run;
      } finally {
        started();
      }
    }

    override async handleToolStart(
      tool: { name?: string } | undefined, inputStr: string, runId: string, parentRunId?: string,
      tags?: string[], metadata?: Record<string, unknown>, runName?: string,
    ): Promise<Run> {
      const toolName = tool?.name ?? (tool as { kwargs?: { name?: string } } | undefined)?.kwargs?.name ?? runName;
      if (toolName !== undefined) {
        toolNames.set(runId, toolName);
        if (toolNames.size > MAX_TOOL_NAMES) toolNames.delete(toolNames.keys().next().value!);
      }
      const run = this.getRunById(runId) ?? this._createRunForToolStart(
        serialized(tool, toolName ?? "tool"), inputStr, runId, parentRunId, tags, metadata, toolName,
      );
      if (includeTool && enabledHooks.has(FirewallHook.TOOL_START)) {
        const text = extractTextFromToolInput(inputStr);
        if (text) {
          await classify(
            text, FIREWALL_HOOK_TO_LABEL[FirewallHook.TOOL_START], runId, toolName, undefined, toolInputOf(inputStr),
          );
        }
      }
      return run;
    }

    override async handleRetrieverStart(
      retriever: unknown, query: string, runId: string, parentRunId?: string,
      tags?: string[], metadata?: Record<string, unknown>,
    ): Promise<Run> {
      const run = this.getRunById(runId) ?? this._createRunForRetrieverStart(
        serialized(retriever, "retriever"), query, runId, parentRunId, tags, metadata,
      );
      if (enabledHooks.has(FirewallHook.RETRIEVER_START) && query.trim()) {
        await classify(query.trim(), FIREWALL_HOOK_TO_LABEL[FirewallHook.RETRIEVER_START], runId);
      }
      return run;
    }

    override async handleLLMEnd(output: unknown, runId: string): Promise<Run> {
      try {
        if (!this.getRunById(runId)) this._createRunForLLMStart(serialized(undefined, "llm"), [], runId);
        await settle(runId);
        if (enabledHooks.has(FirewallHook.LLM_END)) {
          const text = extractTextFromLLMResult(output as Parameters<typeof extractTextFromLLMResult>[0]);
          if (text) await classify(text, FIREWALL_HOOK_TO_LABEL[FirewallHook.LLM_END], runId);
        }
        return await super.handleLLMEnd(output as Parameters<BaseTracerType["handleLLMEnd"]>[0], runId);
      } finally {
        finishRun(runId);
      }
    }

    override async handleToolEnd(
      output: unknown, runId: string, _parentRunId?: string, _tags?: string[], kwargs?: { name?: string },
    ): Promise<Run> {
      try {
        if (!this.getRunById(runId)) this._createRunForToolStart(serialized(undefined, "tool"), "", runId);
        if (includeTool && enabledHooks.has(FirewallHook.TOOL_END)) {
          const text = toolOutputText(output).trim();
          const toolName = kwargs?.name ?? toolNames.get(runId);
          if (text) await classify(text, FIREWALL_HOOK_TO_LABEL[FirewallHook.TOOL_END], runId, toolName);
        }
        await settleRoot(runId);
        return await super.handleToolEnd(output, runId);
      } finally {
        finishRun(runId);
      }
    }

    override async handleRetrieverEnd(documents: ReadonlyArray<{ pageContent?: string }>, runId: string): Promise<Run> {
      try {
        if (!this.getRunById(runId)) this._createRunForRetrieverStart(serialized(undefined, "retriever"), "", runId);
        if (enabledHooks.has(FirewallHook.RETRIEVER_END)) {
          const text = extractTextFromDocuments(documents);
          if (text) await classify(text, FIREWALL_HOOK_TO_LABEL[FirewallHook.RETRIEVER_END], runId);
        }
        await settleRoot(runId);
        return await super.handleRetrieverEnd(documents as Parameters<BaseTracerType["handleRetrieverEnd"]>[0], runId);
      } finally {
        finishRun(runId);
      }
    }

    override async handleChainStart(
      chain: unknown, inputs: Record<string, unknown>, runId: string, parentRunId?: string,
      tags?: string[], metadata?: Record<string, unknown>, runType?: string, name?: string,
    ): Promise<Run> {
      const run = await super.handleChainStart(serialized(chain, "chain"), inputs, runId, parentRunId, tags, metadata, runType, name);
      checkLanded(runId);
      return run;
    }

    override async handleChainEnd(...args: Parameters<BaseTracerType["handleChainEnd"]>): Promise<Run> {
      if (!this.getRunById(args[1])) this._createRunForChainStart(serialized(undefined, "chain"), {}, args[1]);
      try {
        await settleRoot(args[1]);
        return await super.handleChainEnd(...args);
      } finally { finishRun(args[1]); }
    }

    override async handleChainError(...args: Parameters<BaseTracerType["handleChainError"]>): Promise<Run> {
      if (!this.getRunById(args[1])) this._createRunForChainStart(serialized(undefined, "chain"), {}, args[1]);
      try { return await super.handleChainError(...args); } finally { finishRun(args[1]); }
    }

    override async handleLLMError(...args: Parameters<BaseTracerType["handleLLMError"]>): Promise<Run> {
      if (!this.getRunById(args[1])) this._createRunForLLMStart(serialized(undefined, "llm"), [], args[1]);
      try { return await super.handleLLMError(...args); } finally { finishRun(args[1]); }
    }

    override async handleToolError(...args: Parameters<BaseTracerType["handleToolError"]>): Promise<Run> {
      if (!this.getRunById(args[1])) this._createRunForToolStart(serialized(undefined, "tool"), "", args[1]);
      try { return await super.handleToolError(...args); } finally { finishRun(args[1]); }
    }

    override async handleRetrieverError(...args: Parameters<BaseTracerType["handleRetrieverError"]>): Promise<Run> {
      if (!this.getRunById(args[1])) this._createRunForRetrieverStart(serialized(undefined, "retriever"), "", args[1]);
      try { return await super.handleRetrieverError(...args); } finally { finishRun(args[1]); }
    }
  }

  const handler = new SilmarilFirewallHandler();
  finishRun = (runId: string): void => {
    dropScope(runId);
    toolNames.delete(runId);
    handler.finishRun(runId);
  };
  handlerCleanups.set(handler, () => {
    toolNames.clear();
    handler.finishAll();
  });
  if (hold !== undefined) handlerHolds.set(handler, hold);
  return handler;
}

/** Release chunks only once every model start and verdict of the invocation has passed, pulling upstream meanwhile. */
async function* withheld<T>(upstream: AsyncIterable<T>, holds: readonly Deferred[]): AsyncGenerator<T> {
  const iterator = upstream[Symbol.asyncIterator]();
  const buffer: T[] = [];
  const pull = (): Promise<IteratorResult<T>> => {
    const pending = iterator.next();
    pending.catch(() => undefined);
    return pending;
  };
  let next: Promise<IteratorResult<T>> | undefined;
  try {
    for (;;) {
      let step: IteratorResult<T> | undefined;
      if (buffer.length > 0) {
        for (const hold of holds) hold.check(HOLD);
        if (holds.every((hold) => hold.idle())) {
          yield* buffer.splice(0);
          continue;
        }
        if (buffer.length >= MAX_WITHHELD_CHUNKS) {
          await Promise.all(holds.map((hold) => hold.settled()));
          continue;
        }
        // A verdict can win the race while a read is pending. Reuse that read after draining.
        next ??= pull();
        step = await Promise.race([next, Promise.all(holds.map((hold) => hold.settled())).then(() => undefined)]);
        if (step === undefined) continue;
      } else {
        step = await (next ?? pull());
      }
      next = undefined;
      if (step.done) break;
      buffer.push(step.value);
    }
    for (const hold of holds) await hold.join(HOLD);
    yield* buffer;
  } finally {
    await iterator.return?.();
  }
}

function answering(runnable: unknown, isBinding: (thing: unknown) => thing is { bound: unknown }): unknown {
  const seen = new Set<unknown>();
  let inner = runnable;
  for (;;) {
    if (seen.has(inner)) throw new TypeError("Cannot protect cyclic runnable bindings");
    seen.add(inner);
    if (isBinding(inner)) {
      inner = inner.bound;
    } else if (typeof inner === "object" && inner !== null && "runnable" in inner
      && Array.isArray((inner as { fallbacks?: unknown }).fallbacks)) {
      inner = (inner as { runnable: unknown }).runnable;
    } else {
      return inner;
    }
  }
}

function isTool(runnable: unknown): boolean {
  const candidate = runnable as { lc_namespace?: unknown; _call?: unknown } | null;
  return typeof candidate === "object" && candidate !== null && Array.isArray(candidate.lc_namespace)
    && candidate.lc_namespace[1] === "tools" && "schema" in candidate && typeof candidate._call === "function";
}

function modelType(runnable: unknown): unknown {
  const model = runnable as { _modelType?: unknown };
  return typeof model._modelType === "function" ? model._modelType() : undefined;
}

interface ToolCallIdentity {
  readonly id: string;
  readonly name?: string;
}

function identifiedCall(call: unknown): ToolCallIdentity | undefined {
  const { id, name } = (call ?? {}) as { id?: unknown; name?: unknown };
  return typeof id === "string" && id !== "" ? { id, ...(typeof name === "string" ? { name } : {}) } : undefined;
}

function toolCallOf(input: unknown, config: unknown): ToolCallIdentity | undefined {
  const given = input as { type?: unknown } | null;
  const passed = typeof given === "object" && given !== null && given.type === "tool_call" ? identifiedCall(given) : undefined;
  return passed ?? identifiedCall((config as { toolCall?: unknown } | undefined)?.toolCall);
}

function isContentBlocks(content: unknown): content is Array<{ type: string }> {
  return Array.isArray(content) && content.length > 0
    && content.every((block) => typeof block === "object" && block !== null && typeof block.type === "string");
}

/** Protect a runnable using its actual invocation config, including direct model/tool calls. */
export async function protectLangChainRunnable<RunInput, RunOutput, CallOptions extends RunnableConfig = RunnableConfig>(
  firewall: Firewall,
  runnable: Runnable<RunInput, RunOutput, CallOptions>,
  adapterOptions: LangChainAdapterOptions = {},
): Promise<RunnableBindingType<RunInput, RunOutput, CallOptions>> {
  const options = withOutcomeSnapshot(adapterOptions);
  rejectConversationOptions(options);
  firewall.declaredRules(options.outcomes);
  const { Runnable: BaseRunnable, RunnableBinding, RunnableRetry, ensureConfig, mergeConfigs } = await import("@langchain/core/runnables");
  const { IterableReadableStream, concat } = await import("@langchain/core/utils/stream");
  const { AIMessage, AIMessageChunk, ToolMessage, isBaseMessage, isBaseMessageChunk } = await import("@langchain/core/messages");
  const inner = answering(runnable, RunnableBinding.isRunnableBinding);
  const chatModel = modelType(inner) === "base_chat_model";
  const llm = modelType(inner) === "base_llm";
  const tool = isTool(inner);
  const toolName = tool ? (inner as { name?: string }).name : undefined;
  const replied = (
    error: unknown, answerers: readonly unknown[], streamed: boolean, call?: ToolCallIdentity,
  ): RunOutput => {
    if (!(error instanceof OutcomeReply) || !answerers.includes(error.answerer)) throw error;
    const { content } = error;
    if (tool && call !== undefined) {
      if ((content as { lg_name?: unknown } | null)?.lg_name === "Command") {
        throw new FirewallMiddlewareError("a Command cannot answer a tool call; reply with content or a ToolMessage");
      }
      const own = isBaseMessage(content) && ToolMessage.isInstance(content) ? content : undefined;
      const name = toolName ?? call.name ?? own?.name;
      return new ToolMessage({
        content: isBaseMessage(content) ? content.content : isContentBlocks(content) ? content : replyText(content),
        tool_call_id: call.id,
        ...(name === undefined ? {} : { name }),
        ...(own?.artifact === undefined ? {} : { artifact: own.artifact }),
        ...(own?.status === undefined ? {} : { status: own.status }),
        ...(own === undefined ? {} : {
          additional_kwargs: own.additional_kwargs,
          response_metadata: own.response_metadata,
          ...(own.metadata === undefined ? {} : { metadata: own.metadata }),
        }),
      }) as RunOutput;
    }
    if (!chatModel) return content as RunOutput;
    if (isBaseMessage(content)) {
      if (!streamed || isBaseMessageChunk(content)) return content as RunOutput;
      const { tool_calls, usage_metadata } = content as Partial<Pick<InstanceType<typeof AIMessage>, "tool_calls" | "usage_metadata">>;
      return new AIMessageChunk({
        content: content.content,
        additional_kwargs: content.additional_kwargs,
        response_metadata: content.response_metadata,
        ...(content.id === undefined ? {} : { id: content.id }),
        ...(content.name === undefined ? {} : { name: content.name }),
        ...(tool_calls === undefined ? {} : { tool_calls }),
        ...(usage_metadata === undefined ? {} : { usage_metadata }),
      }) as RunOutput;
    }
    return (streamed ? new AIMessageChunk(replyText(content)) : new AIMessage(replyText(content))) as RunOutput;
  };
  const configFactories = [async (config: RunnableConfig): Promise<RunnableConfig> => {
    const effective = ensureConfig(config);
    const handler = await buildLangChainHandler(firewall, options, {
      threadId: validThreadId(effective.configurable?.thread_id),
      signal: effective.signal,
    }, new Deferred(), chatModel || llm || tool);
    return { callbacks: [handler] };
  }];
  // Upstream withConfig/withRetry reconstruct a binding without its factories.
  // Retain ours so normal runnable composition cannot drop protection.
  class ProtectedBinding extends RunnableBinding<RunInput, RunOutput, CallOptions> {
    async scopedConfig(...configs: Parameters<RunnableBindingType<RunInput, RunOutput, CallOptions>["_mergeConfig"]>) {
      const created: BaseCallbackHandler[] = [];
      const scopedFactories = configFactories.map((factory) => async (config: RunnableConfig) => {
        const update = await factory(config);
        // This factory returns exactly its fresh handler. Never dispose inherited
        // caller/parent handlers from a merged callback manager.
        if (Array.isArray(update.callbacks)) created.push(...update.callbacks as BaseCallbackHandler[]);
        return update;
      });
      const scoped = new RunnableBinding({ bound: this.bound, config: this.config, configFactories: scopedFactories });
      const config = await scoped._mergeConfig(...configs);
      return {
        config,
        created,
        holds: created.flatMap((handler) => handlerHolds.get(handler) ?? []),
        dispose: () => { for (const handler of created) handlerCleanups.get(handler)?.(); },
      };
    }
    override async invoke(input: RunInput, options?: Partial<CallOptions>): Promise<RunOutput> {
      const scoped = await this.scopedConfig(options, this.kwargs);
      try {
        return await this.bound.invoke(input, scoped.config);
      } catch (error) {
        return replied(error, scoped.created, false, toolCallOf(input, options));
      } finally {
        scoped.dispose();
      }
    }
    override batch(
      inputs: RunInput[],
      options?: Partial<CallOptions> | Partial<CallOptions>[],
      batchOptions?: RunnableBatchOptions & { returnExceptions?: false },
    ): Promise<RunOutput[]>;
    override batch(
      inputs: RunInput[],
      options?: Partial<CallOptions> | Partial<CallOptions>[],
      batchOptions?: RunnableBatchOptions & { returnExceptions: true },
    ): Promise<(RunOutput | Error)[]>;
    override batch(
      inputs: RunInput[],
      options?: Partial<CallOptions> | Partial<CallOptions>[],
      batchOptions?: RunnableBatchOptions,
    ): Promise<(RunOutput | Error)[]>;
    override batch(
      inputs: RunInput[],
      options?: Partial<CallOptions> | Partial<CallOptions>[],
      batchOptions?: RunnableBatchOptions,
    ): Promise<(RunOutput | Error)[]> {
      const { maxConcurrency } = this.config;
      return BaseRunnable.prototype.batch.call(
        this, inputs, options, maxConcurrency === undefined ? batchOptions : { ...batchOptions, maxConcurrency },
      );
    }
    override async stream(input: RunInput, options?: Partial<CallOptions>) {
      const scoped = await this.scopedConfig(ensureConfig(options as RunnableConfig | undefined), this.kwargs);
      let upstream: AsyncIterable<RunOutput>;
      try {
        upstream = await this.bound.stream(input, scoped.config);
      } catch (error) {
        scoped.dispose();
        const reply = replied(error, scoped.created, true, toolCallOf(input, options));
        return IterableReadableStream.fromAsyncGenerator((async function* () {
          yield reply;
        })());
      }
      const managed = async function* () {
        let delivered = false;
        try {
          for await (const next of withheld(upstream, scoped.holds)) {
            delivered = true;
            yield next;
          }
        } catch (error) {
          if (delivered) throw error;
          yield replied(error, scoped.created, true, toolCallOf(input, options));
        } finally {
          scoped.dispose();
        }
      };
      return IterableReadableStream.fromAsyncGenerator(managed());
    }
    override async *_streamIterator(input: RunInput, options?: Partial<CallOptions>) {
      const stream = await this.stream(input, options);
      yield* stream;
    }
    override async *transform(generator: AsyncGenerator<RunInput>, options?: Partial<CallOptions>): AsyncGenerator<RunOutput> {
      const scoped = await this.scopedConfig(ensureConfig(options as RunnableConfig | undefined), this.kwargs);
      let delivered = false;
      let merged: unknown;
      let mergeable = true;
      const inputs = (async function* () {
        for await (const input of generator) {
          if (mergeable) {
            try {
              merged = merged === undefined ? input : concat(merged as never, input as never);
            } catch {
              merged = undefined;
              mergeable = false;
            }
          }
          yield input;
        }
      })();
      try {
        for await (const next of withheld(this.bound.transform(inputs, scoped.config), scoped.holds)) {
          delivered = true;
          yield next;
        }
      } catch (error) {
        if (delivered) throw error;
        yield replied(error, scoped.created, true, toolCallOf(merged, options));
      } finally {
        scoped.dispose();
      }
    }
    override withConfig(config: Partial<CallOptions>) {
      return new ProtectedBinding({ bound: this.bound, config: mergeConfigs(this.config, config as RunnableConfig), configFactories });
    }
    override withListeners(fields: Parameters<RunnableBindingType<RunInput, RunOutput, CallOptions>["withListeners"]>[0]): ReturnType<RunnableBindingType<RunInput, RunOutput, CallOptions>["withListeners"]> {
      return new RunnableBinding({ bound: this, config: {} }).withListeners(fields);
    }
    override withRetry(fields?: Parameters<RunnableBindingType<RunInput, RunOutput, CallOptions>["withRetry"]>[0]): ReturnType<RunnableBindingType<RunInput, RunOutput, CallOptions>["withRetry"]> {
      return new RunnableRetry({ bound: this, config: {},
        ...(fields?.stopAfterAttempt === undefined ? {} : { maxAttemptNumber: fields.stopAfterAttempt }),
        ...(fields?.onFailedAttempt === undefined ? {} : { onFailedAttempt: fields.onFailedAttempt }),
      });
    }
  }
  const bindings = new Set<Runnable<RunInput, RunOutput, CallOptions>>();
  const installBoundary = (candidate: Runnable<RunInput, RunOutput, CallOptions>): RunnableBindingType<RunInput, RunOutput, CallOptions> => {
    if (!RunnableBinding.isRunnableBinding(candidate)) {
      return new ProtectedBinding({ bound: candidate, config: {}, configFactories });
    }
    if (bindings.has(candidate)) throw new TypeError("Cannot protect cyclic runnable bindings");
    bindings.add(candidate);
    const binding = candidate as RunnableBindingType<RunInput, RunOutput, CallOptions>;
    const Binding = binding.constructor as new (fields: Record<string, unknown>) => RunnableBindingType<RunInput, RunOutput, CallOptions>;
    // Keep native defaults, kwargs, retry settings and config factories outside
    // our boundary. They resolve exactly once before we capture the final config.
    // Reconstruct rather than mutate a runnable owned by the caller.
    return new Binding({ ...binding, bound: installBoundary(binding.bound) });
  };
  // Keep original native layers inside a stable composition shell. Native
  // binding helpers can otherwise reconstruct themselves without their factories.
  class ComposableBinding extends RunnableBinding<RunInput, RunOutput, CallOptions> {
    override withConfig(config: Partial<CallOptions>) {
      return new ComposableBinding({ bound: this.bound, config: mergeConfigs(this.config, config as RunnableConfig) });
    }
    override withListeners(fields: Parameters<RunnableBindingType<RunInput, RunOutput, CallOptions>["withListeners"]>[0]): ReturnType<RunnableBindingType<RunInput, RunOutput, CallOptions>["withListeners"]> {
      return new RunnableBinding({ bound: this, config: {} }).withListeners(fields);
    }
    override withRetry(fields?: Parameters<RunnableBindingType<RunInput, RunOutput, CallOptions>["withRetry"]>[0]): ReturnType<RunnableBindingType<RunInput, RunOutput, CallOptions>["withRetry"]> {
      return new RunnableRetry({ bound: this, config: {},
        ...(fields?.stopAfterAttempt === undefined ? {} : { maxAttemptNumber: fields.stopAfterAttempt }),
        ...(fields?.onFailedAttempt === undefined ? {} : { onFailedAttempt: fields.onFailedAttempt }),
      });
    }
  }
  return new ComposableBinding({ bound: installBoundary(runnable), config: {} });
}
