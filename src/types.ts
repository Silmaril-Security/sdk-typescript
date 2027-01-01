// Copyright (c) 2024-2025 Silmaril Security Inc. All rights reserved.
// PROPRIETARY AND CONFIDENTIAL

import type { FirewallHook, HookLabel } from "./hooks.js";

export type FirewallAction = "allow" | "block";
export type Confidence = "very_low" | "low" | "medium" | "high" | "very_high";
export type Severity = "minimal" | "low" | "moderate" | "high" | "critical";
export type FirewallMode = "shadow" | "warn" | "block";
export type ReviewLevel = "standard" | "deep" | "decision";
export type GovernanceAction = "allow" | "block";
export type GovernanceResourceKind =
  | "agent"
  | "tool"
  | "mcp_server"
  | "mcp_tool"
  | "plugin"
  | "skill"
  | "extension";

export type GovernanceResource =
  | {
      readonly kind: "mcp_tool";
      readonly id: string;
      readonly parentId: string;
    }
  | {
      readonly kind: Exclude<GovernanceResourceKind, "mcp_tool">;
      readonly id: string;
      readonly parentId?: never;
    };

export interface GovernanceContext {
  readonly agent?: string;
  readonly resource?: GovernanceResource;
}

export interface GovernanceDecision {
  readonly action: GovernanceAction;
  readonly ruleId?: string;
  readonly policyVersion: string;
  readonly resource?: GovernanceResource;
  readonly identityRevision?: string;
  readonly reason?: string;
}

export interface BlockResult {
  readonly action: FirewallAction;
  readonly source?: string;
  readonly confidence?: Confidence;
  readonly severity?: Severity;
  readonly outcome?: string;
  /** Triggered outcomes in order, with built-ins first, organization defaults by slug, then request outcomes in declaration order. */
  readonly outcomes?: readonly string[];
  readonly governance?: GovernanceDecision;
  readonly modelId?: string;
  /** Applied review selection acknowledged by the server; not proof that a judge executed. */
  readonly review?: ReviewLevel;
  /** Omitted when neither an explicit local override nor a version 1 response supplies a mode. */
  readonly mode?: FirewallMode;
}

/** What an outcome handler sees about the event that triggered its outcome. */
export interface OutcomeContext<TResult = unknown> {
  /** The triggered outcome this handler is running for. */
  readonly outcome: string;
  /** The verdict, with every triggered outcome on `result.outcomes`. */
  readonly result: BlockResult;
  readonly hook?: HookLabel;
  readonly text: string;
  readonly toolName?: string;
  readonly toolInput?: unknown;
  readonly metadata?: ClassificationMetadata;
  /**
   * Aborts when the protected call is cancelled or another handler ends it. A
   * protected LangChain.js runnable and the Deep Agents middleware pass the
   * framework call's own signal. A bare LangChain.js callback handler cannot
   * read it, so its signal never aborts.
   */
  readonly signal: AbortSignal;
  /** Throws the `FirewallBlockedException` a rule without a handler throws. */
  block(): never;
  /**
   * The reply that replaces the protected call's result: an adapter's native
   * reply or tool denial, or the content itself in `protect()`. A bare
   * LangChain.js callback handler cannot reply, so there it blocks. Called
   * with nothing, it throws `FirewallMiddlewareError`.
   */
  respond(content: unknown): TResult;
}

/**
 * Runs when its outcome triggers in Block mode. `next()` continues to the next
 * triggered outcome and finally the protected call; a returned value replaces
 * the result, returning nothing without calling `next()` keeps the block, and a
 * thrown error reaches the caller unchanged.
 */
export type OutcomeHandler<TResult = unknown> = (
  ctx: OutcomeContext<TResult>,
  next: () => Promise<TResult>,
) => PromiseLike<TResult | void> | TResult | void;

export interface OutcomeRule<TResult = unknown> {
  /** What a custom outcome means. A rule without one handles the served model's built-in outcome of that name. */
  prompt?: string;
  /** Limits the rule to calls with one of these hooks. `unknown` is not a hook a rule can name. */
  hooks?: readonly Exclude<HookLabel, "unknown">[];
  /** Required without a prompt. Defaults to `(ctx) => ctx.block()`. */
  handler?: OutcomeHandler<TResult>;
}

/** Outcome rules by slug, in declaration order. A string is shorthand for `{ prompt }`. */
export type Outcomes<TResult = unknown> = Readonly<Record<string, string | OutcomeRule<TResult>>>;

export interface FirewallOptions {
  apiKey: string;
  apiUrl: string;
  timeoutMs?: number;
  /** Explicit local client default; a per-call or per-adapter mode takes precedence. */
  mode?: FirewallMode;
  /** Explicit client review default; per-call review takes precedence. */
  review?: ReviewLevel;
  /** @deprecated Use mode: "shadow" or mode: "block". */
  shadowMode?: boolean;
  /** Classifications allowed in flight beside the host flow. Default 32. */
  maxConcurrent?: number;
  /** Unjoined background classifications kept per conversation. Default 64. */
  maxQueued?: number;
  /** Custom outcomes and handlers for every call on this client. */
  outcomes?: Outcomes<any>;
}

export type ClassificationMetadata = Readonly<Record<string, unknown>>;

export interface ClassifyOptions {
  /** Explicit local per-call override; authoritative over any response mode. */
  mode?: FirewallMode;
  /** Explicit per-call review selection; takes precedence over the client default. */
  review?: ReviewLevel;
  hook?: HookLabel;
  toolName?: string;
  governance?: GovernanceContext;
  metadata?: ClassificationMetadata;
  requestId?: string;
  /**
   * Cancels this call only. Aborting stops the in-flight request or retry wait
   * and rejects with the signal's reason; sibling calls are unaffected.
   */
  signal?: AbortSignal;
  /** Outcomes for this call, added to the client's. `classify()` sends their prompts and runs no handler. */
  outcomes?: Outcomes<any>;
}

export interface ProtectOptions<TResult> extends Omit<ClassifyOptions, "outcomes"> {
  /** Outcomes for this call, added to the client's. A handler may return a `TResult` in place of the operation's. */
  outcomes?: Outcomes<TResult>;
  /**
   * Cancels this `protect()` call only, at any point before it settles. Aborting
   * aborts the operation's signal and rejects with the signal's reason, even
   * after the input verdict has passed. A signal that is already aborted rejects
   * before the operation starts. A background classification in Shadow or Warn is
   * not cancelled.
   */
  signal?: AbortSignal;
  /** Input classified while the operation runs. */
  text: string;
  /** Extracts llm_output before return. Block waits for its verdict. Shadow and Warn queue the check. */
  output?: (result: TResult) => string;
}

export interface ClassifyBatchOptions {
  /** Explicit local per-call override; authoritative over every response mode. */
  mode?: FirewallMode;
  /** Explicit per-call review selection for the entire batch. */
  review?: ReviewLevel;
  /** One slot per text. Use null for the API's default hook, or omit the array to default all items. */
  hooks?: readonly (HookLabel | null)[];
  toolNames?: readonly (string | undefined)[];
  governance?: readonly (GovernanceContext | undefined)[];
  metadata?: readonly (ClassificationMetadata | undefined)[];
  requestId?: string;
  /**
   * Cancels this batch call only. Aborting stops the in-flight request or retry
   * wait and rejects with the signal's reason; sibling calls are unaffected.
   */
  signal?: AbortSignal;
}

export interface LangChainAdapterOptions {
  hooks?: ReadonlySet<FirewallHook>;
  includeSystem?: boolean;
  includeTool?: boolean;
  failOpen?: boolean;
  logger?: (message: string, error: unknown) => void;
  /** Explicit local adapter override; takes precedence over the client and response modes. */
  mode?: FirewallMode;
  /** @deprecated Use mode: "shadow" or mode: "block". */
  shadowMode?: boolean;
  onClassify?: (event: ClassifyEvent) => void;
  /** Run input and tool-result checks beside the model call and join them before output is used. */
  parallel?: boolean;
  /** Outcomes for every check this adapter makes, added to the client's. */
  outcomes?: Outcomes<any>;
}

export interface LangChainFirewallHandler {
  readonly name: string;
  readonly raiseError: boolean;
  readonly awaitHandlers: boolean;
  handleChatModelStart?: (...args: unknown[]) => unknown;
  handleLLMStart?: (...args: unknown[]) => unknown;
  handleToolStart?: (...args: unknown[]) => unknown;
  handleRetrieverStart?: (...args: unknown[]) => unknown;
  handleLLMEnd?: (...args: unknown[]) => unknown;
  handleToolEnd?: (...args: unknown[]) => unknown;
  handleRetrieverEnd?: (...args: unknown[]) => unknown;
}

export interface ClassifyEvent {
  readonly hook: HookLabel;
  readonly toolName?: string;
  readonly toolCallId?: string;
  readonly runId?: string;
  readonly text: string;
  readonly result: BlockResult;
  readonly blocked: boolean;
  readonly mode: FirewallMode;
  readonly shadowMode: boolean;
}

export interface MiddlewareOptions {
  scanInput?: boolean;
  scanOutput?: boolean;
  scanToolCalls?: boolean;
  /** Explicit local adapter override; takes precedence over the client and response modes. */
  mode?: FirewallMode;
  /** @deprecated Use mode: "shadow" or mode: "block". */
  shadowMode?: boolean;
  /** Called with each block as it is raised, including one an earlier outcome handler then catches and replies to. */
  onBlocked?: (err: Error) => void;
  onClassify?: (event: ClassifyEvent) => void;
  /** Run the input check beside the model call and withhold the result until its verdict. */
  parallel?: boolean;
  /** Shadow and Warn classify in the background unless this is false, which keeps them inline so classification errors reach the caller. */
  failOpen?: boolean;
  /** Outcomes for every check this adapter makes, added to the client's. */
  outcomes?: Outcomes<any>;
}
