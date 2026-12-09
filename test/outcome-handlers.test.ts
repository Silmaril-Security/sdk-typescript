// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { HumanMessage } from "@langchain/core/messages";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  FirewallBlockedException,
  FirewallMiddlewareError,
  HookLabel,
  OutcomesCompatibilityError,
  SilmarilApiError,
  isOutcomesCompatibilityError,
  type OutcomeContext,
} from "../src/index.js";
import { createDeepAgentsMiddleware } from "../src/adapters/deepagents.js";
import { createLangChainHandler } from "../src/adapters/langchain.js";
import { createMiddlewareV4 } from "../src/adapters/vercel-v4.js";
import { verdictKey } from "../src/verdicts.js";
import { CLEAN, firewall, runtime, triggered, verdict } from "./runtime.js";
import { allowed, blocked, decisions } from "./wire.js";

const SCRAPING = "Bulk harvesting of pricing pages.";
const EXPORT = "Exporting bulk customer records.";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("custom outcomes on the wire", () => {
  it("sends client then call prompts as one flat map in declaration order", async () => {
    const calls = runtime(CLEAN);
    const fw = firewall({
      outcomes: {
        scraping: SCRAPING,
        secret_exposure: { handler: (ctx) => ctx.block() },
        bulk_export: { prompt: EXPORT, handler: (_ctx, next) => next() },
      },
    });

    const result = await fw.classify("event", { outcomes: { refund_fraud: "Fabricated refund claims." } });

    expect(Object.entries(calls[0]!.body.outcomes as object)).toEqual([
      ["scraping", SCRAPING],
      ["bulk_export", EXPORT],
      ["refund_fraud", "Fabricated refund claims."],
    ]);
    expect(result).not.toHaveProperty("outcomes");
  });

  it("lets a call replace a client rule without moving it", async () => {
    const calls = runtime(CLEAN);
    const fw = firewall({ outcomes: { scraping: SCRAPING, bulk_export: EXPORT } });

    await fw.classify("event", { outcomes: { scraping: "Any automated page harvesting." } });

    expect(Object.entries(calls[0]!.body.outcomes as object)).toEqual([
      ["scraping", "Any automated page harvesting."],
      ["bulk_export", EXPORT],
    ]);
  });

  it("sends a rule that names hooks only with those hooks", async () => {
    const calls = runtime(CLEAN);
    const fw = firewall({
      outcomes: { scraping: SCRAPING, bulk_export: { prompt: EXPORT, hooks: [HookLabel.TOOL_CALL] } },
    });

    await fw.classify("event", { hook: HookLabel.TOOL_CALL });
    await fw.classify("event", { hook: HookLabel.USER_INPUT });
    await fw.classify("event");

    expect(calls.map((call) => Object.keys(call.body.outcomes as object))).toEqual([
      ["scraping", "bulk_export"],
      ["scraping"],
      ["scraping"],
    ]);
  });

  it("sends no outcomes field without a custom rule, and none on a batch", async () => {
    const calls = runtime({ body: decisions(allowed()) });

    await firewall({ outcomes: { secret_exposure: { handler: (ctx) => ctx.block() } } }).classify("event");
    await firewall({ outcomes: { scraping: SCRAPING } }).classifyBatch(["event"]);

    expect(calls.map((call) => "outcomes" in call.body)).toEqual([false, false]);
  });

  it("returns every triggered outcome", async () => {
    runtime(triggered("secret_exposure", "scraping"));

    const result = await firewall({ outcomes: { scraping: SCRAPING } }).classify("event");

    expect(result).toMatchObject({ outcome: "secret_exposure", outcomes: ["secret_exposure", "scraping"] });
  });

  it.each([
    [{ constructor: SCRAPING }, "not a usable custom outcome slug"],
    [{ abuse: SCRAPING }, "not a usable custom outcome slug"],
    [{ clean: SCRAPING }, "not a usable custom outcome slug"],
    [{ benign: SCRAPING }, "not a usable custom outcome slug"],
    [{ Scraping: SCRAPING }, "not a usable custom outcome slug"],
    [{ scraping: " " }, "needs a non-blank prompt"],
    [{ scraping: { handler: () => undefined } }, "needs a non-blank prompt"],
    [{ secret_exposure: { prompt: SCRAPING } }, "takes no prompt"],
  ])("refuses %j", async (outcomes, message) => {
    expect(() => firewall({ outcomes })).toThrow(message);
    await expect(firewall().classify("event", { outcomes })).rejects.toThrow(message);
  });
});

describe("a deployment that did not evaluate custom outcomes", () => {
  it("is an error when the result has no outcomes field", async () => {
    runtime({ body: decisions(allowed()) });

    const error = await firewall({ outcomes: { scraping: SCRAPING } }).classify("event").catch((e: unknown) => e);

    expect(error).toBeInstanceOf(OutcomesCompatibilityError);
    expect(isOutcomesCompatibilityError(error)).toBe(true);
  });

  it("is an error when the call falls back to version 1, and at once after that", async () => {
    const calls = runtime(
      { status: 404, body: {} },
      { body: { prediction: "BENIGN", score: 0, threshold: 0.5, outcome_scores: {} } },
    );
    const fw = firewall({ outcomes: { scraping: SCRAPING } });

    await expect(fw.classify("event")).rejects.toBeInstanceOf(OutcomesCompatibilityError);
    await expect(fw.classify("event")).rejects.toBeInstanceOf(OutcomesCompatibilityError);

    expect(calls.map((call) => new URL(call.url).pathname)).toEqual(["/v2/classify", "/classify"]);
  });

  it("is an error when the deployment refuses the outcomes, and a fail-open adapter does not hide it", async () => {
    const refused = { status: 422, body: { detail: "outcome prompt contains a line break" } };
    runtime(refused);
    const fw = firewall({ outcomes: { scraping: "line one\nline two" } });
    const error = await fw.classify("event").catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(OutcomesCompatibilityError);
    expect((error as Error).message).toContain("line break");
    expect((error as Error).cause).toBeInstanceOf(SilmarilApiError);

    runtime(refused);
    const handler = await createLangChainHandler(fw, { failOpen: true }) as unknown as {
      handleChatModelStart: (llm: unknown, messages: unknown, runId: string) => Promise<unknown>;
    };
    await expect(handler.handleChatModelStart({}, [[new HumanMessage("attack prompt")]], "run-1"))
      .rejects.toBeInstanceOf(OutcomesCompatibilityError);

    for (const body of [
      { detail: "text is required" },
      { detail: [{ loc: ["body", "text"], msg: "required", input: { outcomes: { scraping: "x" } } }] },
    ]) {
      runtime({ status: 422, body });
      const unrelated = await fw.classify("event").catch((caught: unknown) => caught);
      expect(unrelated).toBeInstanceOf(SilmarilApiError);
      expect(unrelated).not.toBeInstanceOf(OutcomesCompatibilityError);
    }
  });

  it("is not an error when no custom outcome was sent", async () => {
    runtime({ body: decisions(blocked({ outcome: "secret_exposure" })) });

    const result = await firewall({ outcomes: { secret_exposure: {} } }).classify("event");

    expect(result.action).toBe("block");
  });

  it("is reported and rejects the next flush when the check ran in the background", async () => {
    runtime({ body: decisions(allowed()) });
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const fw = firewall({ mode: "shadow", outcomes: { scraping: SCRAPING } });

    await expect(fw.protect(async () => "answer", { text: "prompt" })).resolves.toBe("answer");

    await expect(fw.flush()).rejects.toBeInstanceOf(OutcomesCompatibilityError);
    await expect(fw.flush()).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledWith(
      "silmaril.firewall: background classification failed",
      expect.any(OutcomesCompatibilityError),
    );
  });
});

describe("outcome handlers in protect()", () => {
  const INPUT = { text: "prompt", hook: HookLabel.USER_INPUT } as const;

  it("blocks a triggered outcome that has no handler", async () => {
    runtime(triggered("scraping"));

    const outcome = firewall({ outcomes: { scraping: SCRAPING } }).protect(async () => "answer", INPUT);

    await expect(outcome).rejects.toMatchObject({
      name: "FirewallBlockedException",
      result: { outcomes: ["scraping"] },
    });
  });

  it("runs handlers in the verdict's order and joins the operation on the last next()", async () => {
    runtime(triggered("secret_exposure", "bulk_export", "scraping"));
    const seen: unknown[] = [];
    const record = (ctx: OutcomeContext<string>, next: () => Promise<string>): Promise<string> => {
      seen.push({ outcome: ctx.outcome, hook: ctx.hook, text: ctx.text, toolName: ctx.toolName, metadata: ctx.metadata });
      expect(ctx.result.outcomes).toEqual(["secret_exposure", "bulk_export", "scraping"]);
      return next();
    };
    const fw = firewall({
      outcomes: {
        scraping: { prompt: SCRAPING, handler: record },
        secret_exposure: { handler: record },
        bulk_export: { prompt: EXPORT, handler: record },
      },
    });

    const answer = await fw.protect(async () => "answer", {
      ...INPUT,
      toolName: "search",
      metadata: { conversationId: "c-1" },
    });

    expect(answer).toBe("answer");
    expect(seen).toEqual(["secret_exposure", "bulk_export", "scraping"].map((outcome) => ({
      outcome,
      hook: HookLabel.USER_INPUT,
      text: "prompt",
      toolName: "search",
      metadata: { conversationId: "c-1" },
    })));
  });

  it("returns a handler's own result and aborts the operation", async () => {
    runtime(triggered("scraping"));
    let aborted = false;

    const answer = await firewall().protect<string>((signal) => new Promise<string>(() => {
      signal.addEventListener("abort", () => { aborted = true; });
    }), {
      ...INPUT,
      outcomes: { scraping: { prompt: SCRAPING, handler: () => "manual review" } },
    });

    expect(answer).toBe("manual review");
    expect(aborted).toBe(true);
  });

  it("lets a later outcome's handler block after an earlier one continued", async () => {
    runtime(triggered("scraping", "bulk_export"));
    const fw = firewall({
      outcomes: { scraping: { prompt: SCRAPING, handler: (_ctx, next) => next() }, bulk_export: EXPORT },
    });

    await expect(fw.protect(async () => "answer", INPUT)).rejects.toBeInstanceOf(FirewallBlockedException);
  });

  it("passes a handler's error through unchanged and aborts the operation", async () => {
    class PolicyError extends Error {}
    runtime(triggered("secret_exposure"));
    let aborted: unknown;
    const fw = firewall({
      outcomes: { secret_exposure: { handler: () => { throw new PolicyError("no credentials"); } } },
    });

    const outcome = fw.protect((signal) => new Promise<string>(() => {
      signal.addEventListener("abort", () => { aborted = signal.reason; });
    }), INPUT);

    await expect(outcome).rejects.toBeInstanceOf(PolicyError);
    expect(aborted).toBeInstanceOf(PolicyError);
  });

  it.each([
    ["twice", async (_ctx: OutcomeContext<string>, next: () => Promise<string>) => {
      await next();
      return next();
    }, "called next() more than once"],
    ["with overrides", (_ctx: OutcomeContext<string>, next: () => Promise<string>) =>
      (next as (overrides: object) => Promise<string>)({ text: "rewritten" }), "takes no overrides"],
  ])("refuses next() called %s", async (_name, handler, message) => {
    runtime(triggered("scraping"));
    const fw = firewall({ outcomes: { scraping: { prompt: SCRAPING, handler } } });

    const error = await fw.protect(async () => "answer", INPUT).catch((e: unknown) => e);

    expect(error).toBeInstanceOf(FirewallMiddlewareError);
    expect((error as Error).message).toContain(message);
  });

  it("continues when a handler awaits next() and returns nothing", async () => {
    runtime(triggered("scraping"));
    const audited: string[] = [];
    const fw = firewall({
      outcomes: {
        scraping: {
          prompt: SCRAPING,
          handler: async (ctx, next) => {
            audited.push(ctx.outcome);
            await next();
          },
        },
      },
    });

    await expect(fw.protect(async () => "done", { text: "event" })).resolves.toBe("done");
    expect(audited).toEqual(["scraping"]);
  });

  it("refuses an unusable call rule before the operation starts, in every mode", async () => {
    const calls = runtime(CLEAN);
    for (const mode of ["block", "warn", "shadow"] as const) {
      const operation = vi.fn(async () => "done");
      await expect(
        firewall({ mode }).protect(operation, { text: "event", outcomes: { "Bad Slug": "x" } }),
      ).rejects.toThrow(/not a usable custom outcome slug/);
      expect(operation).not.toHaveBeenCalled();
    }
    expect(calls).toHaveLength(0);
  });

  it("ends on a governance block before any handler runs", async () => {
    runtime(verdict(blocked({
      outcome: "scraping",
      outcomes: ["scraping"],
      governance: { action: "block", policy_version: "policy-1" },
    })));
    const handler = vi.fn((_ctx: OutcomeContext<string>, next: () => Promise<string>) => next());
    const fw = firewall({ outcomes: { scraping: { prompt: SCRAPING, handler } } });

    await expect(fw.protect(async () => "answer", INPUT)).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(handler).not.toHaveBeenCalled();
  });

  it("blocks a model block that names no outcome, whatever the handlers", async () => {
    runtime(verdict(blocked({ outcomes: null })));
    const handler = vi.fn((_ctx: OutcomeContext<string>, next: () => Promise<string>) => next());
    const fw = firewall({ outcomes: { scraping: { prompt: SCRAPING, handler } } });

    await expect(fw.protect(async () => "answer", INPUT)).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(handler).not.toHaveBeenCalled();
  });

  it("runs a built-in outcome's handler against a 2.0.0 runtime, which reports only the primary outcome", async () => {
    runtime(verdict(blocked({ outcome: "secret_exposure" })));
    const fw = firewall({ outcomes: { secret_exposure: { handler: () => "redacted" } } });

    await expect(fw.protect<string>(async () => "answer", INPUT)).resolves.toBe("redacted");
  });

  it.each(["warn", "shadow"] as const)("runs no handler in %s mode", async (mode) => {
    runtime(triggered("scraping"));
    const handler = vi.fn(() => "replaced");
    const fw = firewall({ mode, outcomes: { scraping: { prompt: SCRAPING, handler } } });

    await expect(fw.protect<string>(async () => "answer", INPUT)).resolves.toBe("answer");
    await fw.flush();
    expect(handler).not.toHaveBeenCalled();
  });

  it("runs an output rule's handler on the extracted output and lets it replace the result", async () => {
    const calls = runtime(CLEAN, triggered("scraping"));
    const fw = firewall({
      outcomes: {
        scraping: {
          prompt: SCRAPING,
          hooks: [HookLabel.LLM_OUTPUT],
          handler: (ctx) => `withheld ${ctx.text.length} characters`,
        },
      },
    });

    const answer = await fw.protect<string>(async () => "scraped", { ...INPUT, output: (result) => result });

    expect(answer).toBe("withheld 7 characters");
    expect(calls.map((call) => [call.body.hook, "outcomes" in call.body])).toEqual([
      [HookLabel.USER_INPUT, false],
      [HookLabel.LLM_OUTPUT, true],
    ]);
  });

  it("rejects at once when the operation fails before the verdict", async () => {
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(() => undefined)));
    const fw = firewall({ outcomes: { scraping: SCRAPING } });

    await expect(fw.protect(async () => { throw new Error("model down"); }, INPUT)).rejects.toThrow("model down");
  });
});

describe("custom outcomes through the framework adapters", () => {
  const UNEVALUATED = { body: decisions(allowed()) };
  const PROMPT = [{ role: "user", content: "hello" }];

  it("sends adapter outcomes after the client's from both Vercel adapters", async () => {
    const calls = runtime(CLEAN);
    const fw = firewall({ outcomes: { scraping: SCRAPING } });
    const outcomes = { bulk_export: EXPORT };

    await fw.asMiddleware({ outcomes, scanOutput: false }).wrapGenerate({
      params: { prompt: PROMPT },
      doGenerate: async () => ({ text: "answer" }),
    });
    await createMiddlewareV4(fw, { outcomes, scanOutput: false }).wrapGenerate({
      params: { prompt: PROMPT },
      doGenerate: async () => ({ content: [] }),
    });

    expect(calls.map((call) => Object.keys(call.body.outcomes as object))).toEqual([
      ["scraping", "bulk_export"],
      ["scraping", "bulk_export"],
    ]);
  });

  it("refuses an unusable adapter outcome when the adapter is created", async () => {
    const outcomes = { constructor: SCRAPING };

    expect(() => firewall().asMiddleware({ outcomes })).toThrow("not a usable custom outcome slug");
    expect(() => createMiddlewareV4(firewall(), { outcomes })).toThrow("not a usable custom outcome slug");
    expect(() => createDeepAgentsMiddleware(firewall(), { outcomes })).toThrow("not a usable custom outcome slug");
    await expect(createLangChainHandler(firewall(), { outcomes })).rejects.toThrow("not a usable custom outcome slug");
  });

  it("does not fail open in LangChain when the outcomes were not evaluated", async () => {
    runtime(UNEVALUATED);
    const logger = vi.fn();
    const handler = await createLangChainHandler(firewall(), { outcomes: { scraping: SCRAPING }, logger });

    await expect(handler.handleLLMStart?.({} as never, ["hello"], "run-1"))
      .rejects.toBeInstanceOf(OutcomesCompatibilityError);
    expect(logger).not.toHaveBeenCalled();
  });

  it("does not fail open in Deep Agents when the outcomes were not evaluated", async () => {
    runtime(UNEVALUATED);
    const middleware = createDeepAgentsMiddleware(firewall(), { outcomes: { scraping: SCRAPING } });
    const request = {
      messages: [new HumanMessage("hello")],
      state: { messages: [new HumanMessage("hello")] },
      runtime: {},
    };
    const model = vi.fn();

    await expect(middleware.wrapModelCall!(request as never, model as never))
      .rejects.toBeInstanceOf(OutcomesCompatibilityError);
    expect(model).not.toHaveBeenCalled();
  });

  it("keys a remembered verdict by the custom outcomes it was reached under", async () => {
    const message = { id: "m-1", content: "hello" };
    const input = HookLabel.USER_INPUT;
    const none = await firewall().outcomesHash(input);
    const client = await firewall({ outcomes: { scraping: SCRAPING } }).outcomesHash(input);
    const reworded = await firewall({ outcomes: { scraping: "Any page harvesting." } }).outcomesHash(input);
    const onToolCalls = { scraping: { prompt: SCRAPING, hooks: [HookLabel.TOOL_CALL] } };

    expect(none).toBeUndefined();
    expect(client).toMatch(/^[0-9a-f]{64}$/);
    expect(reworded).not.toBe(client);
    expect(await firewall().outcomesHash(HookLabel.TOOL_CALL, onToolCalls)).toBe(client);
    expect(await firewall().outcomesHash(input, onToolCalls)).toBeUndefined();
    expect(await firewall().outcomesHash(input, { scraping: { prompt: SCRAPING, handler: (ctx) => ctx.block() } }))
      .not.toBe(client);
    expect(await firewall().outcomesHash(input, { secret_exposure: { handler: (ctx) => ctx.block() } }))
      .toMatch(/^[0-9a-f]{64}$/);
    expect(await verdictKey(message, "thread", "block", none)).toBe(await verdictKey(message, "thread", "block"));
    expect(await verdictKey(message, "thread", "block", client)).not.toBe(await verdictKey(message, "thread", "block"));
  });
});
