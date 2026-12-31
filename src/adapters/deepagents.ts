// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

/** Optional Deep Agents integration. Import from @silmaril-security/sdk/adapters/deepagents. */
import { AIMessage, HumanMessage, ToolMessage, isBaseMessage, type BaseMessage } from "@langchain/core/messages";
import { ensureConfig } from "@langchain/core/runnables";
import type { StructuredTool } from "@langchain/core/tools";
import { Command } from "@langchain/langgraph";
import {
  createDeepAgent,
  EMPTY_HARNESS_PROFILE,
  GENERAL_PURPOSE_SUBAGENT,
  getHarnessProfile,
  type AnySubAgent,
  type CompiledSubAgent,
  type HarnessProfile,
} from "deepagents";
import { createAgent, createMiddleware, type CreateAgentParams } from "langchain";

import type { Firewall } from "../firewall.js";
import {
  FirewallBlockedException,
  FirewallMiddlewareError,
  isOutcomesCompatibilityError,
  isReviewCompatibilityError,
} from "../exceptions.js";
import { replyText } from "./enforce.js";
import { HookLabel } from "../hooks.js";
import { validateMode } from "../modes.js";
import { conversationId as conversationOf } from "../pending.js";
import { withOutcomeSnapshot } from "../rules.js";
import type { BlockResult, ClassifyEvent, ClassifyOptions, FirewallMode, Outcomes } from "../types.js";

import { nativeThreadId, rejectConversationOptions } from "./thread-identity.js";
import { Remembered, digest, verdictKey } from "../verdicts.js";

export const SAFE_TOOL_MESSAGE = "Silmaril Firewall blocked this tool interaction. Choose a different safe action.";
export const SAFE_FINAL_MESSAGE = "Silmaril Firewall stopped this request after repeated unsafe actions.";
export const SAFE_OUTPUT_MESSAGE = "Silmaril Firewall blocked this response.";
const BLOCKED_TOOL_MARKER = "silmaril-firewall:v1:blocked-tool";
const issuedBlockedMessages = new WeakSet<ToolMessage>();

// A protected graph is identified by the exact runnable returned by our factory.
// Store the original mode too so a mutable spec cannot change execution
// semantics after its graph has been registered.
const protectedCompiledGraphs = new WeakMap<
  object,
  { readonly firewall: Firewall; readonly mode: "isolated" | "fork" | undefined }
>();
const GENERAL_PURPOSE_DEFAULT_MIDDLEWARE = new Set([
  "FilesystemMiddleware",
  "SummarizationMiddleware",
  "PatchToolCallsMiddleware",
]);
type DeepAgentMiddleware = NonNullable<
  NonNullable<Parameters<typeof createDeepAgent>[0]>["middleware"]
>[number];

function isCompiledMode(value: unknown): value is "isolated" | "fork" {
  return value === "isolated" || value === "fork";
}

function recordValue(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined;
}

function modelCompatName(model: object): string {
  const getName = Reflect.get(model, "getName");
  if (typeof getName !== "function") {
    throw new Error(
      "Protected Deep Agents model-object profiles require a callable getName()",
    );
  }
  const name: unknown = Reflect.apply(getName, model, []);
  if (typeof name !== "string" || !name) {
    throw new Error(
      "Protected Deep Agents model-object getName() must return a non-empty string",
    );
  }
  return name;
}

function optionalModelHint(
  record: object,
  key: string,
  location: string,
): string | undefined {
  const value: unknown = Reflect.get(record, key);
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") {
    throw new Error(
      `Protected Deep Agents ${location}.${key} profile hint must be a string`,
    );
  }
  return value;
}

function configurableDefaults(model: object): Record<string, unknown> | undefined {
  const value: unknown = Reflect.get(model, "_defaultConfig");
  if (value === undefined || value === null) return undefined;
  const defaults = recordValue(value);
  if (defaults === undefined) {
    throw new Error(
      "Protected Deep Agents ConfigurableModel._defaultConfig must be an object",
    );
  }
  return defaults;
}

function modelProviderHint(model: object): string | undefined {
  const name = modelCompatName(model);
  if (name === "ConfigurableModel") {
    const defaults = configurableDefaults(model);
    return defaults === undefined
      ? undefined
      : optionalModelHint(defaults, "modelProvider", "_defaultConfig");
  }
  const providers: Readonly<Record<string, string>> = {
    ChatAnthropic: "anthropic",
    ChatOpenAI: "openai",
    ChatGoogleGenerativeAI: "google",
  };
  return providers[name];
}

function modelIdentifierHint(model: object): string | undefined {
  const name = modelCompatName(model);
  const configurable = name === "ConfigurableModel"
    ? configurableDefaults(model)
    : undefined;
  return (
    (configurable === undefined
      ? undefined
      : optionalModelHint(configurable, "model", "_defaultConfig"))
    ?? optionalModelHint(model, "model_name", name)
    ?? optionalModelHint(model, "modelName", name)
  );
}

function resolveProtectedHarnessProfile(model: unknown): HarnessProfile | undefined {
  if (typeof model === "string") {
    return getHarnessProfile(model);
  }
  if (
    (typeof model !== "object" && typeof model !== "function")
    || model === null
  ) {
    throw new Error(
      "Protected Deep Agents model must be a string or model object",
    );
  }
  const providerHint = modelProviderHint(model);
  const identifierHint = modelIdentifierHint(model);

  if (providerHint && identifierHint && !identifierHint.includes(":")) {
    const exact = getHarnessProfile(`${providerHint}:${identifierHint}`);
    if (exact !== undefined) return exact;
  }
  if (identifierHint?.includes(":")) {
    const exact = getHarnessProfile(identifierHint);
    if (exact !== undefined) return exact;
  }
  if (providerHint) {
    const provider = getHarnessProfile(providerHint);
    if (provider !== undefined) return provider;
  }
  return EMPTY_HARNESS_PROFILE;
}

function applyProfileToolDescriptions<T>(
  tools: readonly T[],
  profile: HarnessProfile | undefined,
): T[] {
  const overrides = profile?.toolDescriptionOverrides ?? {};
  if (Object.keys(overrides).length === 0) return [...tools];
  return tools.map((tool) => {
    if (
      (typeof tool !== "object" && typeof tool !== "function")
      || tool === null
    ) {
      return tool;
    }
    const name: unknown = Reflect.get(tool, "name");
    if (typeof name !== "string" || !(name in overrides)) return tool;
    return Object.assign(
      Object.create(Object.getPrototypeOf(tool)),
      tool,
      { description: overrides[name] },
    );
  });
}

function generalPurposeRootOverrides(
  profile: HarnessProfile | undefined,
  middleware: readonly DeepAgentMiddleware[],
): DeepAgentMiddleware[] {
  const profileMiddleware = profile?.extraMiddleware ?? [];
  if (typeof profileMiddleware === "function" && middleware.length > 0) {
    throw new Error(
      "Protected Deep Agents cannot preserve root middleware overrides when the active profile uses an extraMiddleware factory; use a static profile middleware array",
    );
  }
  const names = new Set(GENERAL_PURPOSE_DEFAULT_MIDDLEWARE);
  names.add("SkillsMiddleware");
  if (Array.isArray(profileMiddleware)) {
    for (const entry of profileMiddleware) names.add(entry.name);
  }
  for (const excluded of profile?.excludedMiddleware ?? []) {
    names.delete(excluded);
  }
  return middleware.filter((entry) => names.has(entry.name));
}

function applyGeneralPurposeProfile(
  profile: HarnessProfile | undefined,
): Pick<AnySubAgent, "description"> & { systemPrompt: string } {
  const config = profile?.generalPurposeSubagent;
  if (config?.systemPrompt !== undefined) {
    return {
      description: config.description ?? GENERAL_PURPOSE_SUBAGENT.description,
      systemPrompt: config.systemPrompt,
    };
  }
  let systemPrompt =
    profile?.baseSystemPrompt ?? GENERAL_PURPOSE_SUBAGENT.systemPrompt;
  if (profile?.systemPromptSuffix !== undefined) {
    systemPrompt = systemPrompt
      ? `${systemPrompt}\n\n${profile.systemPromptSuffix}`
      : profile.systemPromptSuffix;
  }
  return {
    description: config?.description ?? GENERAL_PURPOSE_SUBAGENT.description,
    systemPrompt,
  };
}

export interface DeepAgentsMiddlewareOptions {
  mode?: FirewallMode;
  failOpen?: boolean;
  maxBlockedAttempts?: number;
  onClassify?: (event: ClassifyEvent) => void;
  /** Classify user input and tool results while the next model call runs. Tool calls and model output still wait for their verdict. */
  parallel?: boolean;
  /** Outcomes for every check this middleware makes, added to the client's. */
  outcomes?: Outcomes<any>;
}

function textOf(message: { content: unknown }): string {
  return typeof message.content === "string" ? message.content : JSON.stringify(message.content);
}

/** The text of a handler's reply where a different message type is needed: a message's own text, anything else as written. */
function replyContent(reply: unknown): string {
  if (reply instanceof Command) {
    throw new FirewallMiddlewareError("a Command can be returned only as a Deep Agents model turn");
  }
  return isBaseMessage(reply) ? textOf(reply) : replyText(reply);
}

function textOfStructuredValue(value: unknown, seen = new WeakSet<object>()): string {
  if (value == null) return "";
  if (typeof value !== "object") return String(value);
  if (seen.has(value)) return "[circular]";
  seen.add(value);
  if (Array.isArray(value)) return value.map((item) => textOfStructuredValue(item, seen)).join("\n");
  return Object.entries(value).map(([key, item]) => `${key}: ${textOfStructuredValue(item, seen)}`).join("\n");
}

function stripAllowedMarker(result: ToolMessage | Command): ToolMessage | Command {
  const strip = (message: ToolMessage): ToolMessage => {
    if (message.additional_kwargs?.silmarilBlocked !== BLOCKED_TOOL_MARKER) return message;
    if (issuedBlockedMessages.has(message)) return message;
    const { silmarilBlocked: _marker, ...additional_kwargs } = message.additional_kwargs;
    // Tool providers may return frozen messages or metadata. Copy rather
    // than mutating a result owned by the caller.
    return new ToolMessage({ ...message, additional_kwargs });
  };
  if (ToolMessage.isInstance(result)) return strip(result);
  if (result instanceof Command) {
    const update = result.update;
    if (update && !Array.isArray(update) && "messages" in update && Array.isArray(update.messages)) {
      const originalMessages = update.messages;
      const messages = originalMessages.map((message) => ToolMessage.isInstance(message) ? strip(message) : message);
      if (messages.some((message, index) => message !== originalMessages[index])) {
        return new Command({ ...result, update: { ...update, messages } });
      }
    }
  }
  return result;
}

function remoteLineage(config: unknown): Record<string, unknown> {
  const record = (v: unknown): Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : {};
  const native = record(record(config).metadata);
  const parent = record(record(record(config).configurable).deepagents_parent);
  const lineage = Object.fromEntries(Object.entries({
    parent_thread_id: native.parent_thread_id ?? parent.thread_id,
    subagent_name: native.subagent_name,
  }).filter(([, value]) => typeof value === "string" && value.trim().length > 0));
  return Object.keys(lineage).length ? { langgraph: lineage } : {};
}

function remoteNotification(message: { additional_kwargs?: Record<string, unknown> }): boolean {
  const extra = message.additional_kwargs ?? {};
  // Notification metadata selects inspection, never authority.
  return (typeof extra.lc_source === "string" && extra.lc_source.includes("async_subagent"))
    || (extra.deepagents_notification !== null && typeof extra.deepagents_notification === "object");
}

interface Decision {
  enforce: boolean;
  mode: FirewallMode | undefined;
  cacheable?: boolean;
  /** What an outcome handler returned in place of the adapter's own safe message. */
  reply?: unknown;
  /** Resolves true once a background classification has completed. */
  observed?: Promise<boolean>;
}

const ASYNC_TASK_TOOLS: ReadonlySet<string> = new Set([
  "start_async_task", "check_async_task", "update_async_task", "cancel_async_task", "list_async_tasks",
]);

function lastIndexWhere<T>(items: readonly T[], predicate: (item: T) => boolean): number {
  for (let index = items.length - 1; index >= 0; index--) {
    if (predicate(items[index]!)) return index;
  }
  return -1;
}

function blockedToolMessage(toolCallId: string, name: string | undefined, id?: string): ToolMessage {
  const message = new ToolMessage({
    content: SAFE_TOOL_MESSAGE,
    tool_call_id: toolCallId,
    ...(name === undefined ? {} : { name }),
    ...(id === undefined ? {} : { id }),
    additional_kwargs: { silmarilBlocked: BLOCKED_TOOL_MARKER },
  });
  issuedBlockedMessages.add(message);
  return message;
}

function isBlockedToolMessage(message: BaseMessage): boolean {
  return ToolMessage.isInstance(message) && message.content === SAFE_TOOL_MESSAGE
    && message.additional_kwargs?.silmarilBlocked === BLOCKED_TOOL_MARKER;
}

function rewriteInPlace(message: AIMessage, turn: AIMessage): void {
  const { tool_calls: _toolCalls, function_call: _functionCall, ...additional_kwargs } = message.additional_kwargs ?? {};
  const safe = {
    content: turn.content,
    tool_calls: turn.tool_calls ?? [],
    invalid_tool_calls: turn.invalid_tool_calls ?? [],
    additional_kwargs,
    ...("tool_call_chunks" in message ? { tool_call_chunks: [] } : {}),
  };
  Object.assign(message, safe);
  Object.assign(message.lc_kwargs, safe);
}

export function createDeepAgentsMiddleware(firewall: Firewall, middlewareOptions: DeepAgentsMiddlewareOptions = {}) {
  const options = withOutcomeSnapshot(middlewareOptions);
  rejectConversationOptions(options);
  const maxBlockedAttempts = options.maxBlockedAttempts ?? 3;
  if (!Number.isInteger(maxBlockedAttempts) || maxBlockedAttempts < 1) {
    throw new Error("maxBlockedAttempts must be a positive integer");
  }
  const effectiveMode = validateMode(options.mode) ?? firewall.mode;
  const toolResultChecks = new Remembered<Promise<Decision>>();
  const parallel = options.parallel ?? false;
  const background = (effectiveMode === "shadow" || effectiveMode === "warn") && options.failOpen !== false;
  const inputOutcomesKey = firewall.outcomesHash(HookLabel.USER_INPUT, options.outcomes);
  const notificationOutcomesKey = firewall.outcomesHash(HookLabel.TOOL_RESPONSE, options.outcomes);
  inputOutcomesKey.catch(() => undefined);
  notificationOutcomesKey.catch(() => undefined);
  const queued = parallel && !background;

  const decide = async (
    result: BlockResult, text: string, hook: HookLabel, request: ClassifyOptions,
    toolInput?: unknown, signal?: AbortSignal,
  ): Promise<Decision> => {
    const { toolName } = request;
    const mode = effectiveMode ?? result.mode ?? "block";
    const blocked = result.action !== "allow";
    if (options.onClassify) {
      try {
        void Promise.resolve(options.onClassify({ hook, ...(toolName === undefined ? {} : { toolName }), text, result, blocked, mode, shadowMode: mode === "shadow" })).catch(() => undefined);
      } catch {
        // Observation callbacks do not change enforcement.
      }
    }
    if (!blocked || mode !== "block") return { enforce: false, mode, cacheable: true };
    const defaultBlock = new FirewallBlockedException({
      promptText: text,
      hook,
      ...(toolName === undefined ? {} : { toolName }),
      result,
    });
    let returned: unknown;
    try {
      returned = await firewall.enforce<unknown>({
        result,
        text,
        hook,
        ...(toolName === undefined ? {} : { toolName }),
        ...(toolInput === undefined ? {} : { toolInput }),
        ...(request.metadata === undefined ? {} : { metadata: request.metadata }),
        signal: signal ?? new AbortController().signal,
        outcomes: options.outcomes,
        block: () => {
          throw defaultBlock;
        },
        respond: (content: unknown) => content,
      }, async () => undefined);
    } catch (error) {
      if (error !== defaultBlock) throw error;
      return { enforce: true, mode, cacheable: true };
    }
    return returned === undefined ? { enforce: false, mode } : { enforce: true, mode, reply: returned };
  };

  const modelReply = (decision: Decision): AIMessage | Command => {
    const { reply } = decision;
    if (reply === undefined) return new AIMessage(SAFE_OUTPUT_MESSAGE);
    return AIMessage.isInstance(reply) || reply instanceof Command ? reply : new AIMessage(replyContent(reply));
  };

  const toolReply = (decision: Decision, toolCallId: string, name: string | undefined, id?: string): ToolMessage => {
    const { reply } = decision;
    if (reply === undefined) return blockedToolMessage(toolCallId, name, id);
    const own = ToolMessage.isInstance(reply) ? reply : undefined;
    const named = name ?? own?.name;
    const identified = id ?? own?.id;
    return new ToolMessage({
      content: own === undefined ? replyContent(reply) : own.content,
      tool_call_id: toolCallId,
      ...(named === undefined ? {} : { name: named }),
      ...(identified === undefined ? {} : { id: identified }),
      ...(own?.artifact === undefined ? {} : { artifact: own.artifact }),
      ...(own?.status === undefined ? {} : { status: own.status }),
      ...(own === undefined ? {} : {
        additional_kwargs: own.additional_kwargs,
        response_metadata: own.response_metadata,
      }),
    });
  };

  // The request is built when the check is prepared, so a queued check never reads live agent state.
  const prepare = (
    config: ReturnType<typeof ensureConfig>,
    text: string, hook: HookLabel, conversationId: string | undefined, toolName?: string, toolInput?: unknown,
  ): ((queue: (call: () => Promise<BlockResult>) => Promise<BlockResult>) => Promise<Decision>) => {
    if (!text.trim()) return async () => ({ enforce: false, mode: effectiveMode });
    const request: ClassifyOptions = {
      hook,
      ...(background || config.signal === undefined ? {} : { signal: config.signal }),
      ...(toolName === undefined ? {} : { toolName }),
      ...(effectiveMode === undefined ? {} : { mode: effectiveMode }),
      ...(options.outcomes === undefined ? {} : { outcomes: options.outcomes }),
      metadata: { ...(conversationId === undefined ? {} : { conversationId }), ...remoteLineage(config) },
    };
    if (background) {
      const observed = firewall.observe(text, request).then(async (result) => {
        if (result !== undefined) await decide(result, text, hook, request, toolInput, config.signal);
        return result !== undefined;
      });
      return async () => ({ enforce: false, mode: effectiveMode, observed });
    }
    return async (queue) => {
      let result: BlockResult;
      try {
        result = await queue(() => firewall.classify(text, request));
      } catch (error) {
        request.signal?.throwIfAborted();
        if (isReviewCompatibilityError(error) || isOutcomesCompatibilityError(error)) throw error;
        if (options.failOpen === false) throw error;
        return { enforce: false, mode: effectiveMode };
      }
      return decide(result, text, hook, request, toolInput, config.signal);
    };
  };

  const classify = (
    text: string, hook: HookLabel, conversationId: string | undefined, toolName?: string, toolInput?: unknown,
  ): Promise<Decision> => {
    const config = ensureConfig();
    const check = prepare(config, text, hook, conversationId, toolName, toolInput);
    const conversation = conversationOf({ conversationId });
    const decision = check(queued ? (call) => firewall.pending.submit(call, conversation, config.signal) : (call) => call());
    decision.catch(() => undefined);
    return decision;
  };

  const toolResultKey = async (conversationId: string | undefined, toolCallId: string, text: string): Promise<string> =>
    JSON.stringify([conversationId ?? null, toolCallId, await digest(text)]);

  const unverifiedToolResults = async (messages: readonly BaseMessage[], conversationId: string | undefined) => {
    const lastModelTurn = lastIndexWhere(messages, (message) => AIMessage.isInstance(message));
    const results: Array<{ index: number; message: ToolMessage; decision: Promise<Decision> }> = [];
    for (const [index, message] of messages.entries()) {
      if (index <= lastModelTurn || !ToolMessage.isInstance(message) || isBlockedToolMessage(message)) continue;
      const text = textOf(message);
      const decision = toolResultChecks.take(await toolResultKey(conversationId, message.tool_call_id, text))
        ?? classify(text, HookLabel.TOOL_RESPONSE, conversationId, message.name);
      results.push({ index, message, decision });
    }
    return results;
  };

  const rememberAllowed = (key: string | undefined, decision: Decision): void => {
    if (key === undefined) return;
    if (decision.cacheable && !decision.enforce) firewall.verdicts.set(key, false);
    void decision.observed?.then((completed) => {
      if (completed) firewall.verdicts.set(key, false);
    });
  };

  return createMiddleware({
    name: "SilmarilDeepAgentsMiddleware",
    wrapModelCall: async (request, handler) => {
      const conversationId = nativeThreadId(request.runtime, undefined, undefined, ensureConfig());
      const messages = [...request.messages];
      const notifications: Array<{ index: number; key: string | undefined; decision: Promise<Decision> }> = [];
      for (const [index, message] of request.messages.entries()) {
        if (!remoteNotification(message)) continue;
        const key = await verdictKey(message, conversationId, effectiveMode, notificationOutcomesKey);
        const cached = firewall.verdicts.get(key);
        if (cached !== undefined) {
          if (cached) messages[index] = new HumanMessage({ content: SAFE_TOOL_MESSAGE, ...(message.id === undefined ? {} : { id: message.id }) });
          continue;
        }
        const decision = classify(textOf(message), HookLabel.TOOL_RESPONSE, conversationId, "async_subagent");
        if (!queued) await decision;
        notifications.push({ index, key, decision });
      }
      const toolResults = queued ? await unverifiedToolResults(request.messages, conversationId) : [];
      const history = request.state.messages;
      const lastUserIndex = lastIndexWhere(history, (message) => HumanMessage.isInstance(message));
      const blockedCount = history.slice(lastUserIndex + 1).filter(isBlockedToolMessage).length;
      const latestUserIndex = lastIndexWhere(request.messages, (message) => HumanMessage.isInstance(message) && !remoteNotification(message));
      const latestUser = latestUserIndex < 0 ? undefined : request.messages[latestUserIndex]!;
      const inputKey = latestUser === undefined ? undefined : await verdictKey(latestUser, conversationId, effectiveMode, inputOutcomesKey);
      const checksInput = latestUser !== undefined
        && (blockedCount >= maxBlockedAttempts || firewall.verdicts.get(inputKey) !== false);
      // The blocked-attempt cap needs the verdict first, so the race stops once it is reached.
      const racesModel = queued && blockedCount < maxBlockedAttempts;
      const firstRequest = { ...request, messages: [...messages] };
      const running = racesModel ? Promise.resolve().then(() => handler(firstRequest)) : undefined;
      running?.catch(() => undefined);
      const inputDecision = checksInput ? await classify(textOf(latestUser), HookLabel.USER_INPUT, conversationId) : undefined;
      if (inputDecision?.enforce) {
        const reply = modelReply(inputDecision);
        if (reply instanceof Command && running !== undefined) {
          void running.then((raced) => {
            if (AIMessage.isInstance(raced)) rewriteInPlace(raced, new AIMessage(SAFE_OUTPUT_MESSAGE));
          }, () => undefined);
        }
        return reply;
      }
      if (inputDecision !== undefined) rememberAllowed(inputKey, inputDecision);
      let changed = false;
      for (const { index, key, decision } of notifications) {
        const verdict = await decision;
        if (key !== undefined && verdict.cacheable) firewall.verdicts.set(key, verdict.enforce);
        rememberAllowed(key, verdict);
        if (verdict.enforce) {
          const message = request.messages[index]!;
          messages[index] = new HumanMessage({
            content: verdict.reply === undefined ? SAFE_TOOL_MESSAGE : replyContent(verdict.reply),
            ...(message.id === undefined ? {} : { id: message.id }),
          });
          changed = true;
        }
      }
      const replacements: ToolMessage[] = [];
      let lateDenials = 0;
      for (const { index, message, decision } of toolResults) {
        const verdict = await decision;
        if (!verdict.enforce) continue;
        const replacement = toolReply(verdict, message.tool_call_id, message.name, message.id);
        messages[index] = replacement;
        if (message.id !== undefined) replacements.push(replacement);
        if (verdict.reply === undefined) lateDenials += 1;
        changed = true;
      }
      const capMode = effectiveMode ?? inputDecision?.mode ?? "block";
      const discarded = changed && running !== undefined
        ? await running.then((result) => result, () => undefined)
        : undefined;
      const withState = (final: AIMessage | Command, raw: unknown): AIMessage | Command => {
        if (final instanceof Command && final !== raw && AIMessage.isInstance(raw)) {
          rewriteInPlace(raw, new AIMessage(SAFE_OUTPUT_MESSAGE));
        }
        if (replacements.length === 0) return final;
        if (final instanceof Command && final !== raw) return withReplacements(final, replacements);
        if (!AIMessage.isInstance(final) || final === raw) return new Command({ update: { messages: replacements } });
        if (AIMessage.isInstance(raw)) {
          rewriteInPlace(raw, final);
          return new Command({ update: { messages: replacements } });
        }
        return new Command({ update: { messages: [...replacements, final] } });
      };
      // Only genuine Block markers count, and the terminal cap requires current effective Block mode.
      if (blockedCount + lateDenials >= maxBlockedAttempts && capMode === "block") {
        return withState(new AIMessage(SAFE_FINAL_MESSAGE), discarded);
      }
      const response = changed || running === undefined
        ? await handler({ ...request, messages })
        : await running;
      const outputText = response instanceof Command ? textOfStructuredValue(response.update)
        : AIMessage.isInstance(response) ? textOf(response) : undefined;
      if (outputText !== undefined) {
        const outputDecision = await classify(outputText, HookLabel.LLM_OUTPUT, conversationId);
        if (outputDecision.enforce) return withState(modelReply(outputDecision), response);
      }
      return withState(response, response);
    },
    afterAgent: async (state, runtime) => {
      if (!queued) return undefined;
      const conversationId = nativeThreadId(runtime, undefined, undefined, ensureConfig());
      const replacements: ToolMessage[] = [];
      for (const { message, decision } of await unverifiedToolResults((state as { messages: BaseMessage[] }).messages, conversationId)) {
        const verdict = await decision;
        if (verdict.enforce && message.id !== undefined) {
          replacements.push(toolReply(verdict, message.tool_call_id, message.name, message.id));
        }
      }
      return replacements.length === 0 ? undefined : { messages: replacements };
    },
    wrapToolCall: async (request, handler) => {
      const conversationId = nativeThreadId(request.runtime, undefined, undefined, ensureConfig());
      const safe = (): ToolMessage => blockedToolMessage(request.toolCall.id ?? "", request.toolCall.name);
      const denied = async (verdict: Decision): Promise<ToolMessage> => {
        const message = toolReply(verdict, request.toolCall.id ?? "", request.toolCall.name);
        if (verdict.reply !== undefined && queued) {
          toolResultChecks.set(
            await toolResultKey(conversationId, message.tool_call_id, textOf(message)),
            Promise.resolve({ enforce: false, mode: verdict.mode }),
          );
        }
        return message;
      };
      const callDecision = await classify(
        JSON.stringify(request.toolCall.args ?? {}), HookLabel.TOOL_CALL, conversationId, request.toolCall.name, request.toolCall.args,
      );
      if (callDecision.enforce) return denied(callDecision);
      const result = await handler(request);
      let resultText: string;
      try {
        resultText = ToolMessage.isInstance(result) ? textOf(result)
          : result instanceof Command ? textOfStructuredValue(result.update) : String(result);
      } catch {
        // Content cannot be inspected, but the backend still resolves the
        // enforcement mode. Observation modes retain the original result.
        const decision = await classify("[uninspectable tool result]", HookLabel.TOOL_RESPONSE, conversationId, request.toolCall.name);
        if (decision.enforce) return denied(decision);
        return decision.mode === "block" ? safe() : stripAllowedMarker(result);
      }
      const decision = classify(resultText, HookLabel.TOOL_RESPONSE, conversationId, request.toolCall.name);
      if (queued && request.toolCall.id && ToolMessage.isInstance(result)) {
        toolResultChecks.set(await toolResultKey(conversationId, request.toolCall.id, resultText), decision);
        return stripAllowedMarker(result);
      }
      const verdict = await decision;
      if (verdict.enforce) {
        if (ASYNC_TASK_TOOLS.has(request.toolCall.name)
          && result instanceof Command && result.update && !Array.isArray(result.update)
          && "asyncTasks" in result.update) {
          return new Command({ update: { messages: [await denied(verdict)], asyncTasks: result.update.asyncTasks } });
        }
        return denied(verdict);
      }
      return stripAllowedMarker(result);
    },
  });
}

/** A handler's `Command` reply that also replaces denied tool results in state, by message id. */
function withReplacements(reply: Command, replacements: readonly ToolMessage[]): Command {
  const update = reply.update;
  const merged = Array.isArray(update)
    ? [["messages", replacements] as [string, unknown], ...update]
    : {
      ...update,
      messages: [...replacements, ...[(update as { messages?: unknown } | undefined)?.messages ?? []].flat()],
    };
  return new Command({
    update: merged,
    ...(reply.goto === undefined ? {} : { goto: reply.goto }),
    ...(reply.graph === undefined ? {} : { graph: reply.graph }),
    ...(reply.resume === undefined ? {} : { resume: reply.resume }),
  });
}

export interface ProtectedCompiledSubagentOptions extends Omit<CreateAgentParams, "middleware" | "mode"> {
  name: string;
  description: string;
  mode?: "isolated" | "fork";
  middleware?: CreateAgentParams["middleware"];
  silmaril?: DeepAgentsMiddlewareOptions;
}

/** Compile a subagent with Silmaril middleware and register that exact graph. */
export function createProtectedCompiledSubagent(firewall: Firewall, options: ProtectedCompiledSubagentOptions): CompiledSubAgent {
  rejectConversationOptions(options);
  const { name, description, mode, silmaril, middleware = [], ...agentOptions } = options;
  if (mode !== undefined && !isCompiledMode(mode)) {
    throw new Error("Compiled subagent mode must be isolated or fork");
  }
  const runnable = createAgent({
    ...agentOptions,
    middleware: [...middleware, createDeepAgentsMiddleware(firewall, silmaril)] as const,
  });
  protectedCompiledGraphs.set(runnable, { firewall, mode });
  return {
    name,
    description,
    runnable,
    ...(mode === undefined ? {} : { mode }),
  };
}

export interface ProtectedDeepAgentOptions extends Omit<NonNullable<Parameters<typeof createDeepAgent>[0]>, "subagents" | "middleware"> {
  subagents?: readonly AnySubAgent[];
  /** Only pass specs returned by createProtectedCompiledSubagent for this client. */
  protectedCompiledSubagents?: readonly CompiledSubAgent[];
  middleware?: NonNullable<Parameters<typeof createDeepAgent>[0]>["middleware"];
  silmaril?: DeepAgentsMiddlewareOptions;
}

/** Protect this graph and inline children; support native remote subagents.
 * Deploy each remote graph with this constructor too. Parent checks cover
 * delegation/results; the child's middleware enforces its internal actions.
 */
export function createProtectedDeepAgent(firewall: Firewall, options: ProtectedDeepAgentOptions = {}) {
  rejectConversationOptions(options);
  const { silmaril, subagents = [], protectedCompiledSubagents = [], middleware = [], ...agentOptions } = options;
  const model = agentOptions.model ?? "anthropic:claude-sonnet-4-6";
  const harnessProfile = resolveProtectedHarnessProfile(model);
  const parentTools = agentOptions.tools ?? [];
  const effectiveParentTools = applyProfileToolDescriptions(
    parentTools,
    harnessProfile,
  );
  const protectedSubagents = subagents.map((subagent) => {
    if ("runnable" in subagent) {
      throw new Error("Compiled subagents must use createProtectedCompiledSubagent");
    }
    if ("graphId" in subagent) return { ...subagent };
    return { ...subagent, middleware: [...(subagent.middleware ?? []), createDeepAgentsMiddleware(firewall, silmaril)] };
  });
  const gpConfig = harnessProfile?.generalPurposeSubagent;
  if (
    gpConfig?.enabled !== false
    && !protectedSubagents.some(
      (subagent) => subagent.name === GENERAL_PURPOSE_SUBAGENT.name,
    )
  ) {
    const inheritedMiddleware = generalPurposeRootOverrides(
      harnessProfile,
      middleware,
    );
    protectedSubagents.unshift({
      ...GENERAL_PURPOSE_SUBAGENT,
      ...applyGeneralPurposeProfile(harnessProfile),
      model,
      tools: effectiveParentTools as StructuredTool[],
      ...(agentOptions.skills === undefined ? {} : { skills: agentOptions.skills }),
      middleware: [
        ...inheritedMiddleware,
        createDeepAgentsMiddleware(firewall, silmaril),
      ],
    });
  }
  for (const spec of protectedCompiledSubagents) {
    const registration = spec.runnable
      ? protectedCompiledGraphs.get(spec.runnable)
      : undefined;
    const candidateMode: unknown = spec.mode;
    if (
      registration?.firewall !== firewall
      || (candidateMode !== undefined && !isCompiledMode(candidateMode))
      || candidateMode !== registration.mode
    ) {
      throw new Error("Compiled subagents must be built with createProtectedCompiledSubagent for this Firewall client");
    }
  }
  return createDeepAgent({
    ...agentOptions,
    middleware: [...middleware, createDeepAgentsMiddleware(firewall, silmaril)],
    subagents: [...protectedSubagents, ...protectedCompiledSubagents],
  });
}
