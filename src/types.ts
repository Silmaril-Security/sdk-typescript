// Copyright (c) 2024-2025 Silmaril Security Inc. All rights reserved.
// PROPRIETARY AND CONFIDENTIAL

import type { FirewallHook, HookLabel } from "./hooks.js";
import type { HarmfulOutcome, PrimaryOutcome } from "./outcomes.js";

export type Prediction = "BENIGN" | "MALICIOUS";
export type FirewallMode = "shadow" | "warn" | "block";
export type ReviewLevel = "standard" | "deep";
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
  readonly prediction: Prediction;
  readonly score: number;
  readonly threshold: number;
  /** Applied review selection acknowledged by the server; not proof that a judge executed. */
  readonly review?: ReviewLevel;
  /** Omitted when neither an explicit local override nor the response supplies a mode. */
  readonly mode?: FirewallMode;
  readonly primaryOutcome?: PrimaryOutcome;
  readonly outcomeScores?: Readonly<Partial<Record<HarmfulOutcome, number>>>;
  readonly detectorScores?: Readonly<Partial<Record<HarmfulOutcome, number>>>;
  readonly detectorCounts?: Readonly<Partial<Record<HarmfulOutcome, number>>>;
  readonly governance?: GovernanceDecision;
}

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
}

export interface ProtectOptions<TResult> extends ClassifyOptions {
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
  /** Extracts model output to classify as llm_output before the result is returned. */
  output?: (result: TResult) => string;
}

export interface ClassifyBatchOptions {
  /** Explicit local per-call override; authoritative over every response mode. */
  mode?: FirewallMode;
  /** Explicit per-call review selection for the entire batch. */
  review?: ReviewLevel;
  hooks?: readonly HookLabel[];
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
  onBlocked?: (err: Error) => void;
  onClassify?: (event: ClassifyEvent) => void;
  /** Run the input check beside the model call and withhold the result until its verdict. */
  parallel?: boolean;
  /** Shadow and Warn classify in the background unless this is false, which keeps them inline so classification errors reach the caller. */
  failOpen?: boolean;
}
