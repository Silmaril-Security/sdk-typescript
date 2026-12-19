// Copyright (c) 2024-2025 Silmaril Security Inc. All rights reserved.
// PROPRIETARY AND CONFIDENTIAL

import type { HookLabel } from "./hooks.js";
import type { BlockResult, ReviewLevel } from "./types.js";

const MAX_PROMPT_DISPLAY_LEN = 100;

export interface MalformedInputDetails {
  field?: string;
  inputIndex?: number;
  charOffset?: number;
  malformedToken?: string;
  codePoint?: string;
  reason?: string;
}

export class FirewallBlockedException extends Error {
  readonly promptText: string;
  readonly runId: string | undefined;
  readonly hook: HookLabel | undefined;
  readonly toolName: string | undefined;
  readonly toolCallId: string | undefined;
  readonly result: BlockResult | undefined;

  constructor(params: {
    promptText: string;
    runId?: string;
    hook?: HookLabel;
    toolName?: string;
    toolCallId?: string;
    result?: BlockResult;
  }) {
    super(FirewallBlockedException.formatMessage(params));
    this.name = "FirewallBlockedException";
    this.promptText = params.promptText;
    this.runId = params.runId;
    this.hook = params.hook;
    this.toolName = params.toolName;
    this.toolCallId = params.toolCallId;
    this.result = params.result;
    Object.setPrototypeOf(this, FirewallBlockedException.prototype);
  }

  private static formatMessage(params: {
    promptText: string;
    result?: BlockResult;
  }): string {
    const truncated =
      params.promptText.length > MAX_PROMPT_DISPLAY_LEN
        ? `${params.promptText.slice(0, MAX_PROMPT_DISPLAY_LEN)}...`
        : params.promptText;
    const decidedBy = params.result?.source === "governance" ? " governance policy" : "";
    return `Request blocked by Silmaril Firewall${decidedBy}: '${truncated}'`;
  }
}

/** @deprecated Use FirewallBlockedException instead. */
export const PromptBlockedException = FirewallBlockedException;
/** @deprecated Use FirewallBlockedException instead. */
export type PromptBlockedException = FirewallBlockedException;

const REVIEW_COMPATIBILITY_ERROR_BRAND = Symbol.for(
  "@silmaril-security/sdk/ReviewCompatibilityError",
);

export class ReviewCompatibilityError extends Error {
  readonly requestedReview: ReviewLevel;
  readonly acknowledgedReview: unknown;

  constructor(requestedReview: ReviewLevel, acknowledgedReview: unknown, options?: { cause?: unknown }) {
    super(
      `Silmaril review compatibility error: ${reviewMismatch(acknowledgedReview, options?.cause)} for requested ${requestedReview} review`,
      options,
    );
    this.name = "ReviewCompatibilityError";
    this.requestedReview = requestedReview;
    this.acknowledgedReview = acknowledgedReview;
    Object.defineProperty(this, REVIEW_COMPATIBILITY_ERROR_BRAND, {
      value: true,
      enumerable: false,
      configurable: false,
      writable: false,
    });
    Object.setPrototypeOf(this, ReviewCompatibilityError.prototype);
  }
}

function reviewMismatch(acknowledgedReview: unknown, cause: unknown): string {
  if (cause instanceof SilmarilApiError) {
    return `the deployment does not offer it: version 2 of the classify API answered HTTP ${cause.status}`;
  }
  return acknowledgedReview === undefined
    ? "the response omitted its acknowledgement"
    : "the response acknowledgement did not match";
}

export function isReviewCompatibilityError(error: unknown): error is ReviewCompatibilityError {
  return hasBrand(error, REVIEW_COMPATIBILITY_ERROR_BRAND);
}

function hasBrand(error: unknown, brand: symbol): boolean {
  if ((typeof error !== "object" && typeof error !== "function") || error === null) {
    return false;
  }
  try {
    return Object.getOwnPropertyDescriptor(error, brand)?.value === true;
  } catch {
    return false;
  }
}

const OUTCOMES_COMPATIBILITY_ERROR_BRAND = Symbol.for(
  "@silmaril-security/sdk/OutcomesCompatibilityError",
);

/** Custom outcomes were sent to a deployment that did not evaluate them. */
export class OutcomesCompatibilityError extends Error {
  constructor(detail: string, options?: { cause?: unknown }) {
    super(`Silmaril outcomes compatibility error: ${detail}; the custom outcomes were not evaluated`, options);
    this.name = "OutcomesCompatibilityError";
    Object.defineProperty(this, OUTCOMES_COMPATIBILITY_ERROR_BRAND, {
      value: true,
      enumerable: false,
      configurable: false,
      writable: false,
    });
    Object.setPrototypeOf(this, OutcomesCompatibilityError.prototype);
  }
}

export function isOutcomesCompatibilityError(error: unknown): error is OutcomesCompatibilityError {
  return hasBrand(error, OUTCOMES_COMPATIBILITY_ERROR_BRAND);
}

/**
 * An outcome handler misused its context: it called `next` twice, after it
 * returned, or with overrides this version does not support; called
 * `respond` with nothing; returned a value the Vercel AI SDK middleware cannot
 * use as a reply; or returned a LangGraph `Command` where it cannot reply: to a
 * tool call of a protected runnable, or anywhere in the Deep Agents middleware
 * but the model's turn.
 */
export class FirewallMiddlewareError extends Error {
  constructor(message: string) {
    super(`Firewall: ${message}`);
    this.name = "FirewallMiddlewareError";
    Object.setPrototypeOf(this, FirewallMiddlewareError.prototype);
  }
}

export class SilmarilApiError extends Error {
  readonly status: number;
  readonly statusText: string;
  readonly body: string;
  readonly details: MalformedInputDetails | undefined;
  readonly error: string | undefined;
  readonly apiMessage: string | undefined;

  constructor(params: {
    status: number;
    statusText: string;
    body: string;
    details?: MalformedInputDetails;
    error?: string;
    apiMessage?: string;
  }) {
    const statusText = params.statusText ? ` ${params.statusText}` : "";
    super(`Silmaril API error ${params.status}${statusText}`);
    this.name = "SilmarilApiError";
    this.status = params.status;
    this.statusText = params.statusText;
    this.body = params.body;
    const parsed = parseErrorBody(params.body);
    this.details = params.details ?? parsed.details;
    this.error = params.error ?? parsed.error;
    this.apiMessage = params.apiMessage ?? parsed.apiMessage;
    Object.setPrototypeOf(this, SilmarilApiError.prototype);
  }
}

function parseErrorBody(body: string): {
  details: MalformedInputDetails | undefined;
  error: string | undefined;
  apiMessage: string | undefined;
} {
  try {
    const parsed = JSON.parse(body) as unknown;
    if (!parsed || typeof parsed !== "object") {
      return { details: undefined, error: undefined, apiMessage: undefined };
    }
    const data = parsed as Record<string, unknown>;
    return {
      details:
        data.details && typeof data.details === "object"
          ? (data.details as MalformedInputDetails)
          : undefined,
      error: typeof data.error === "string" ? data.error : undefined,
      apiMessage: typeof data.message === "string" ? data.message : undefined,
    };
  } catch {
    return { details: undefined, error: undefined, apiMessage: undefined };
  }
}
