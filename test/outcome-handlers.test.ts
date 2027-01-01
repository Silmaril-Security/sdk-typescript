// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { HumanMessage } from "@langchain/core/messages";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  FirewallBlockedException,
  FirewallMiddlewareError,
  HookLabel,
  OutcomesCompatibilityError,
  ReviewCompatibilityError,
  SilmarilApiError,
  isOutcomesCompatibilityError,
  type OutcomeContext,
  type OutcomeHandler,
  type Outcomes,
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

    expect(calls.map((call) => Object.keys(call.body.outcomes as object))).toEqual([
      ["scraping", "bulk_export"],
      ["scraping"],
    ]);
  });

  it("refuses a call without a hook while a rule is limited to hooks, before sending it", async () => {
    const calls = runtime(CLEAN);
    const limited = firewall({
      outcomes: { scraping: SCRAPING, bulk_export: { prompt: EXPORT, hooks: [HookLabel.TOOL_CALL] } },
    });
    const operation = vi.fn(async () => "answer");
    const refusal = 'custom outcome "bulk_export" is limited to hooks; pass a hook';

    await expect(limited.classify("event")).rejects.toThrow(refusal);
    await expect(limited.protect(operation, { text: "event" })).rejects.toThrow(refusal);
    await expect(limited.classify("event", { outcomes: { bulk_export: EXPORT } })).resolves.toMatchObject({ action: "allow" });
    await firewall({ outcomes: { scraping: SCRAPING } }).classify("event");

    expect(operation).not.toHaveBeenCalled();
    expect(calls.map((call) => call.body.outcomes)).toEqual([
      { scraping: SCRAPING, bulk_export: EXPORT },
      { scraping: SCRAPING },
    ]);
  });

  it("leaves a hook-limited rule without a prompt off a call without a hook, where its outcome blocks", async () => {
    const calls = runtime(verdict(blocked({ outcome: "secret_exposure", outcomes: ["secret_exposure"] })));
    const handler = vi.fn(() => "redacted");
    const fw = firewall({
      outcomes: { scraping: SCRAPING, secret_exposure: { hooks: [HookLabel.TOOL_RESPONSE], handler } },
    });

    await expect(fw.protect(async () => "answer", { text: "event" })).rejects.toBeInstanceOf(FirewallBlockedException);
    await expect(fw.protect(async () => "answer", { text: "event", hook: HookLabel.TOOL_RESPONSE })).resolves.toBe("redacted");

    expect(handler).toHaveBeenCalledOnce();
    expect(calls.map((call) => call.body.outcomes)).toEqual([{ scraping: SCRAPING }, { scraping: SCRAPING }]);
  });

  it("sends no outcomes field without a custom rule, and none on a batch", async () => {
    const calls = runtime({ body: decisions(allowed()) });
    const builtIn = firewall({ outcomes: { secret_exposure: { handler: (ctx) => ctx.block() } } });

    await builtIn.classify("event");
    await builtIn.classifyBatch(["event"]);

    expect(calls.map((call) => "outcomes" in call.body)).toEqual([false, false]);
  });

  it("returns every triggered outcome", async () => {
    runtime(triggered("secret_exposure", "scraping"));

    const result = await firewall({ outcomes: { scraping: SCRAPING } }).classify("event");

    expect(result).toMatchObject({ outcome: "secret_exposure", outcomes: ["secret_exposure", "scraping"] });
  });

  it("leaves a slug that clashes with a built-in outcome for the deployment to refuse", async () => {
    const calls = runtime(CLEAN);
    const outcomes = { information_disclosure: SCRAPING, abuse: SCRAPING, benign: SCRAPING, prompt_attack: SCRAPING };

    await firewall({ outcomes }).classify("event");

    expect(calls[0]!.body.outcomes).toEqual(outcomes);
  });

  it.each([
    [{ Scraping: SCRAPING }, "not a usable outcome slug"],
    [{ "1scraping": SCRAPING }, "not a usable outcome slug"],
    [{ __proto__scraping: SCRAPING }, "not a usable outcome slug"],
    [{ scraping: " " }, "needs a non-blank prompt"],
    [{ scraping: {} }, "needs a prompt or a handler"],
    [{ scraping: { hooks: [HookLabel.USER_INPUT] } }, "needs a prompt or a handler"],
  ])("refuses %j", async (outcomes, message) => {
    expect(() => firewall({ outcomes })).toThrow(message);
    await expect(firewall().classify("event", { outcomes })).rejects.toThrow(message);
  });

  it.each([
    [{ scraping: undefined }, "must be a prompt string or a rule object"],
    [{ scraping: [SCRAPING] }, "must be a prompt string or a rule object"],
    [{ scraping: { prompt: SCRAPING, hooks: "user_input" } }, "hooks must be a non-empty list of hook labels"],
    [{ scraping: { prompt: SCRAPING, hooks: ["user-input"] } }, "hooks must be a non-empty list of hook labels"],
    [{ scraping: { prompt: SCRAPING, hooks: [] } }, "hooks must be a non-empty list of hook labels"],
    [{ scraping: { prompt: SCRAPING, hooks: [HookLabel.UNKNOWN] } }, "hooks must be a non-empty list of hook labels"],
    [{ scraping: "Truncated emoji \uD83D" }, "prompt is not valid Unicode text"],
    [{ scraping: { prompt: SCRAPING, handler: "block" } }, "handler must be a function"],
  ])("refuses the malformed rule %j", (outcomes, message) => {
    expect(() => firewall({ outcomes: outcomes as never })).toThrow(message);
  });

  it("refuses a later rule without a prompt for a custom outcome an earlier layer declares", async () => {
    const calls = runtime(CLEAN);
    const handler: OutcomeHandler<any> = (_ctx, next) => next();
    const fw = firewall({ outcomes: { scraping: SCRAPING } });
    const later = { scraping: { handler } };
    const message = "custom outcome scraping needs a prompt; an earlier layer declares it with one";

    await expect(fw.classify("event", { outcomes: later })).rejects.toThrow(message);
    await expect(fw.protect(async () => "answer", { text: "event", outcomes: later })).rejects.toThrow(message);
    expect(() => fw.asMiddleware({ outcomes: later })).toThrow(message);
    expect(() => createDeepAgentsMiddleware(fw, { outcomes: later })).toThrow(message);
    await expect(createLangChainHandler(fw, { outcomes: later })).rejects.toThrow(message);
    expect(calls).toHaveLength(0);

    await firewall({ outcomes: later }).classify("event", { outcomes: { scraping: SCRAPING } });
    expect(firewall({ outcomes: later }).asMiddleware({ outcomes: { scraping: SCRAPING } })).toBeDefined();
    expect(calls[0]!.body.outcomes).toEqual({ scraping: SCRAPING });
  });

  it("keeps the rules it was given, whatever later happens to the caller's objects", async () => {
    const calls = runtime(CLEAN);
    const rule = { prompt: SCRAPING, hooks: [HookLabel.USER_INPUT] as Exclude<HookLabel, "unknown">[] };
    const outcomes: Record<string, unknown> = { scraping: rule };
    const fw = firewall({ outcomes: outcomes as never });
    outcomes.Bad = "y";
    rule.prompt = "Changed.";
    rule.hooks.push(HookLabel.TOOL_CALL);

    await fw.classify("event", { hook: HookLabel.USER_INPUT });
    await fw.classify("event", { hook: HookLabel.TOOL_CALL });

    expect(calls.map((call) => call.body.outcomes)).toEqual([{ scraping: SCRAPING }, undefined]);
  });
});

describe("a deployment that did not evaluate custom outcomes", () => {
  it("is an error when the result has no outcomes field", async () => {
    runtime({ body: decisions(allowed()) });

    const error = await firewall({ outcomes: { scraping: SCRAPING } }).classify("event").catch((e: unknown) => e);

    expect(error).toBeInstanceOf(OutcomesCompatibilityError);
    expect(isOutcomesCompatibilityError(error)).toBe(true);
  });

  it("is an error when version 2 is not served, without a version 1 request or a remembered fallback", async () => {
    const version1 = { body: { prediction: "BENIGN", score: 0, threshold: 0.5, outcome_scores: {} } };
    const calls = runtime(
      { status: 404, body: {} },
      { status: 405, body: {} },
      { status: 403, body: { message: "Missing Authentication Token" } },
      { status: 403, body: {} },
      version1,
      version1,
      CLEAN,
    );
    const fw = firewall();
    const outcomes = { scraping: SCRAPING };

    for (const status of [404, 405, 403]) {
      const error = await fw.classify("event", { outcomes }).catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(OutcomesCompatibilityError);
      expect((error as Error).message).toContain(`version 2 of the classify API answered HTTP ${status}`);
      expect((error as Error).cause).toMatchObject({ status });
    }
    await expect(fw.classify("event")).resolves.toMatchObject({ action: "allow" });
    await expect(fw.classify("event")).resolves.toMatchObject({ action: "allow" });
    await expect(fw.classify("event", { outcomes })).resolves.toMatchObject({ action: "allow" });

    expect(calls.map((call) => new URL(call.url).pathname)).toEqual([
      "/v2/classify", "/v2/classify", "/v2/classify", "/v2/classify", "/classify", "/classify", "/v2/classify",
    ]);
  });

  it("leaves any other 403 the API error it is, so a fail-open adapter fails open", async () => {
    const fw = firewall({ outcomes: { scraping: SCRAPING } });
    const calls = runtime({ status: 403, body: { message: "Forbidden" } });
    const forbidden = await fw.classify("event").catch((caught: unknown) => caught);
    expect(forbidden).toBeInstanceOf(SilmarilApiError);
    expect(forbidden).not.toBeInstanceOf(OutcomesCompatibilityError);

    vi.stubGlobal("fetch", vi.fn(async () => new Response("<html>Forbidden</html>", { status: 403 })));
    const unreadable = await fw.classify("event").catch((caught: unknown) => caught);
    expect(unreadable).toMatchObject({ name: "SilmarilApiError", status: 403 });
    expect(unreadable).not.toBeInstanceOf(OutcomesCompatibilityError);

    runtime({ status: 403, body: { message: "Forbidden" } });
    const logger = vi.fn();
    const handler = await createLangChainHandler(fw, { failOpen: true, logger }) as unknown as {
      handleChatModelStart: (llm: unknown, messages: unknown, runId: string) => Promise<unknown>;
    };
    await handler.handleChatModelStart({}, [[new HumanMessage("attack prompt")]], "run-1");
    expect(logger).toHaveBeenCalled();
    expect(calls.map((call) => new URL(call.url).pathname)).toEqual(["/v2/classify"]);
  });

  it("is an error when version 2 answers with a version 1 body, which still adapts without outcomes", async () => {
    const calls = runtime({ body: { prediction: "BENIGN", score: 0, threshold: 0.5, outcome_scores: {} } });
    const fw = firewall();

    const error = await fw.classify("event", { outcomes: { scraping: SCRAPING } }).catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(OutcomesCompatibilityError);
    expect((error as Error).message).toContain("the deployment answered with a version 1 response");
    await expect(fw.classify("event")).resolves.toMatchObject({ action: "allow" });
    expect(calls.map((call) => new URL(call.url).pathname)).toEqual(["/v2/classify", "/v2/classify"]);
  });

  it("does not let a fail-open adapter hide a deployment without version 2", async () => {
    const calls = runtime({ status: 404, body: {} });
    const handler = await createLangChainHandler(firewall({ outcomes: { scraping: SCRAPING } }), {
      failOpen: true,
    }) as unknown as {
      handleChatModelStart: (llm: unknown, messages: unknown, runId: string) => Promise<unknown>;
    };

    await expect(handler.handleChatModelStart({}, [[new HumanMessage("attack prompt")]], "run-1"))
      .rejects.toBeInstanceOf(OutcomesCompatibilityError);
    expect(calls.map((call) => new URL(call.url).pathname)).toEqual(["/v2/classify"]);
  });

  it("reads a version 1 verdict whose primary outcome is not a string", async () => {
    runtime(
      { status: 404, body: {} },
      { body: { prediction: "MALICIOUS", score: 1, threshold: 0.5, outcome_scores: { x: 1 }, primary_outcome: 7 } },
    );

    const result = await firewall().classify("event");

    expect(result.action).toBe("block");
    expect(result.outcome).toBeUndefined();
    expect(result.outcomes).toBeUndefined();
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

    runtime({
      status: 422,
      body: { detail: [{ loc: ["body", "outcomes", "scraping"], msg: "String should have at most 512 characters" }] },
    });
    const listed = await fw.classify("event").catch((caught: unknown) => caught);
    expect(listed).toBeInstanceOf(OutcomesCompatibilityError);

    for (const body of [
      { detail: "text is required" },
      { detail: "primary_outcome threshold misconfigured" },
      { detail: [{ loc: ["body", "text"], msg: "required", input: { outcomes: { scraping: "x" } } }] },
      { detail: [{ loc: ["body", "texts"], msg: "an outcome prompt is not the problem" }] },
    ]) {
      runtime({ status: 422, body });
      const unrelated = await fw.classify("event").catch((caught: unknown) => caught);
      expect(unrelated).toBeInstanceOf(SilmarilApiError);
      expect(unrelated).not.toBeInstanceOf(OutcomesCompatibilityError);
    }
  });

  it("batches when no item's hook would send a custom outcome", async () => {
    const calls = runtime({ body: decisions(allowed(), allowed()) });
    const fw = firewall({ outcomes: { bulk_export: { prompt: EXPORT, hooks: [HookLabel.TOOL_CALL] } } });

    await fw.classifyBatch(["a", "b"], { hooks: [HookLabel.USER_INPUT, HookLabel.USER_INPUT] });
    await expect(fw.classifyBatch(["a"], { hooks: [HookLabel.TOOL_CALL] }))
      .rejects.toBeInstanceOf(OutcomesCompatibilityError);
    await expect(fw.classifyBatch(["a", "b"], { hooks: [HookLabel.USER_INPUT, null] }))
      .rejects.toThrow('custom outcome "bulk_export" is limited to hooks; pass a hook');

    expect(calls).toHaveLength(1);
  });

  it("is an error to batch on a client with custom outcomes", async () => {
    const calls = runtime(CLEAN);

    await expect(firewall({ outcomes: { scraping: SCRAPING } }).classifyBatch(["a", "b"]))
      .rejects.toBeInstanceOf(OutcomesCompatibilityError);
    expect(calls).toHaveLength(0);
  });

  it("is not an error when no custom outcome was sent", async () => {
    runtime({ body: decisions(blocked({ outcome: "secret_exposure" })) });

    const result = await firewall({ outcomes: { secret_exposure: { handler: (ctx) => ctx.block() } } }).classify("event");

    expect(result.action).toBe("block");
  });

  it.each([
    "outcomes cannot be combined with texts",
    "outcomes exceed 16 rules",
    'outcome slug "Bad" must match ^[a-z][a-z0-9_]{0,63}$',
    'outcome slug "x" is reserved',
    'outcome "x" must have a non-blank prompt',
    'outcome "x" prompt exceeds 500 characters',
    'outcome "x" prompt must be one line without control characters',
    "custom outcomes are not supported by this deployment's decision model",
    "this tenant is not entitled to per-request custom outcomes",
    "this tenant does not accept request outcomes",
    'outcome slug "x" was refused by prompt screening',
    'outcome slug "x" prompt was refused by prompt screening',
    "custom outcomes cannot be screened for this tenant",
    'outcome slug "x" is already defined by the tenant\'s default outcomes',
    'outcome slug "x" collides with the tenant\'s active legacy outcomes',
    "default and request outcomes together exceed 16 rules",
    "custom outcomes need an authenticated organization or API key",
    "outcome options take 1100 tokens; at most 1024 are allowed",
    'Failed to deserialize the JSON body into the target type: outcomes: outcomes contains "x" more than once at line 1 column 40',
  ])("reads the 422 %j as a refusal of the outcomes", async (detail) => {
    runtime({ status: 422, body: { detail } });

    const error = await firewall({ outcomes: { scraping: SCRAPING } }).classify("event").catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(OutcomesCompatibilityError);
  });

  it.each([
    ["{\"detail\": \"Outcomes exceed 16 rules\", \"message\": 42}", true],
    ["{\"detail\": null, \"message\": \"Outcomes are not accepted\"}", false],
    ["{\"message\": \"outcomes are not accepted\"}", false],
    ["{\"detail\": {\"reason\": \"x\"}, \"message\": \"outcomes are not accepted\"}", false],
    ["{\"detail\": 5, \"message\": \"outcomes are not accepted\"}", false],
    ["{\"detail\": \"\", \"message\": \"outcomes are not accepted\"}", false],
    ["{\"message\": [{\"loc\": [\"body\", \"outcomes\"]}]}", false],
    ["{\"detail\": \"primary_outcome threshold misconfigured\", \"message\": \"outcomes\"}", false],
  ])("reads the 422 body %s as a refusal of the outcomes: %s", async (body, refused) => {
    runtime({ status: 422, body: JSON.parse(body) as Record<string, unknown> });

    const error = await firewall({ outcomes: { scraping: SCRAPING } }).classify("event").catch((caught: unknown) => caught);

    expect(error instanceof OutcomesCompatibilityError).toBe(refused);
  });

  it.each([
    "primary_outcome threshold misconfigured",
    "metadata.outcome_hint must be a string",
    "outcome_hint is invalid",
    "text must not be empty",
  ])("leaves the 422 %j an API error", async (detail) => {
    runtime({ status: 422, body: { detail } });

    const error = await firewall({ outcomes: { scraping: SCRAPING } }).classify("event").catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(SilmarilApiError);
    expect(error).not.toBeInstanceOf(OutcomesCompatibilityError);
  });

  it("is reported, and not given to a later flush, when a background check fails while no flush waits", async () => {
    runtime({ body: decisions(allowed()) });
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const fw = firewall({ mode: "shadow", outcomes: { scraping: SCRAPING } });

    await expect(fw.protect(async () => "answer", { text: "prompt" })).resolves.toBe("answer");
    await vi.waitFor(() => expect(warn).toHaveBeenCalledWith(
      "silmaril.firewall: background classification failed",
      expect.any(OutcomesCompatibilityError),
    ));

    await expect(fw.flush()).resolves.toBeUndefined();
  });

  it.each([CLEAN, { body: decisions() }])("still requires review acknowledgement for valid outcomes or an empty result list", async (reply) => {
    runtime(reply);
    const fw = firewall({ review: "deep", outcomes: { scraping: SCRAPING } });
    await expect(fw.classify("event")).rejects.toBeInstanceOf(ReviewCompatibilityError);
  });

  it.each([{}, { outcomes: "scraping" }])("reports incompatible outcomes %j to waiting flushes when review is missing", async (fields) => {
    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    vi.stubGlobal("fetch", async () => {
      await pending;
      return new Response(JSON.stringify(decisions(allowed(fields))));
    });
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const fw = firewall({ mode: "shadow", review: "deep", outcomes: { scraping: SCRAPING } });
    await fw.protect(async () => "answer", { text: "question" });
    const waiting = [fw.flush(), fw.flush()];
    release();
    await Promise.all(waiting.map((flush) => expect(flush).rejects.toBeInstanceOf(OutcomesCompatibilityError)));
    await expect(fw.flush()).resolves.toBeUndefined();
  });

  it("rejects every flush waiting when a background check's outcomes were not evaluated, and no later one", async () => {
    let releaseSlow!: () => void;
    const slow = new Promise<void>((resolve) => { releaseSlow = resolve; });
    let answerUnevaluated!: () => void;
    const unevaluated = new Promise<void>((resolve) => { answerUnevaluated = resolve; });
    vi.stubGlobal("fetch", vi.fn(async (_url: unknown, init: RequestInit) => {
      const { text } = JSON.parse(init.body as string) as { text: string };
      await (text === "slow" ? slow : text === "unevaluated" ? unevaluated : undefined);
      return new Response(JSON.stringify(text === "unevaluated" ? decisions(allowed()) : CLEAN.body));
    }));
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const fw = firewall({ mode: "shadow", outcomes: { scraping: SCRAPING } });
    await fw.protect(async () => "answer", { text: "slow" });
    await fw.protect(async () => "answer", { text: "unevaluated" });

    const waiting = [fw.flush(), fw.flush()];
    answerUnevaluated();
    await vi.waitFor(() => expect(warn).toHaveBeenCalledWith(
      "silmaril.firewall: background classification failed",
      expect.any(OutcomesCompatibilityError),
    ));
    const later = fw.flush();
    releaseSlow();

    const flushes = await Promise.allSettled([...waiting, later]);
    expect(flushes.map((flush) => flush.status)).toEqual(["rejected", "rejected", "fulfilled"]);
    expect(flushes.slice(0, 2).map((flush) => (flush as PromiseRejectedResult).reason))
      .toEqual([expect.any(OutcomesCompatibilityError), expect.any(OutcomesCompatibilityError)]);
    await fw.protect(async () => "answer", { text: "fixed" });
    await expect(fw.flush()).resolves.toBeUndefined();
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

  it("runs rules without a prompt first, then custom outcomes, each as declared", async () => {
    runtime(triggered("tagging", "secret_exposure", "abuse", "prompt_attack", "scraping"));
    const seen: string[] = [];
    const record = (ctx: OutcomeContext<string>, next: () => Promise<string>): Promise<string> => {
      seen.push(ctx.outcome);
      return next();
    };
    const fw = firewall({
      outcomes: {
        scraping: { prompt: SCRAPING, handler: record },
        prompt_attack: { handler: record },
        tagging: { prompt: EXPORT, handler: record },
        abuse: { handler: record },
        secret_exposure: { handler: record },
      },
    });

    await expect(fw.protect(async () => "answer", INPUT)).resolves.toBe("answer");
    expect(seen).toEqual(["prompt_attack", "abuse", "secret_exposure", "scraping", "tagging"]);
  });

  it.each<[string, OutcomeHandler<string>, string]>([
    ["replies without next()", (ctx) => ctx.respond("reply") as string, "reply"],
    ["catches the block around next()", async (_ctx, next) => {
      try {
        return await next();
      } catch {
        return "fallback";
      }
    }, "fallback"],
  ])("runs a built-in outcome's handler that %s before a custom outcome declared without a handler", async (_name, handler, expected) => {
    const declarations: readonly Outcomes<string>[string][] = [
      "Fabricated refund claims.",
      { prompt: "Fabricated refund claims.", handler: (ctx) => ctx.block() },
    ];
    for (const refundFraud of declarations) {
      runtime(triggered("secret_exposure", "refund_fraud"));
      const ran = vi.fn(handler);
      const fw = firewall({ outcomes: { refund_fraud: refundFraud, secret_exposure: { handler: ran } } });

      await expect(fw.protect(async () => "answer", INPUT)).resolves.toBe(expected);
      expect(ran).toHaveBeenCalledTimes(1);
    }
  });

  it.each<[string, OutcomeHandler<string>]>([
    ["replies without next()", (ctx) => ctx.respond("reply") as string],
    ["catches the block around next()", async (_ctx, next) => {
      try {
        return await next();
      } catch {
        return "fallback";
      }
    }],
  ])("blocks on a triggered outcome no rule declares before a built-in outcome's handler that %s runs", async (_name, handler) => {
    runtime(triggered("secret_exposure", "prompt_attack"));
    const ran = vi.fn(handler);
    const fw = firewall({ outcomes: { secret_exposure: { handler: ran } } });

    await expect(fw.protect(async () => "answer", INPUT)).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(ran).not.toHaveBeenCalled();
  });

  it("runs a built-in outcome's handler, which may throw or log and continue, before a plain custom rule blocks", async () => {
    class SecurityPolicyError extends Error {}
    const logged = vi.fn();

    runtime(triggered("secret_exposure", "refund_fraud"));
    const throwing = firewall({
      outcomes: {
        refund_fraud: "Fabricated refund claims.",
        secret_exposure: { handler: () => { throw new SecurityPolicyError("secrets"); } },
      },
    });
    await expect(throwing.protect(async () => "answer", INPUT)).rejects.toBeInstanceOf(SecurityPolicyError);

    runtime(triggered("code_generation", "refund_fraud"));
    const logging = firewall({
      outcomes: {
        refund_fraud: "Fabricated refund claims.",
        code_generation: { handler: (ctx, next) => { logged(ctx.outcome); return next(); } },
      },
    });
    await expect(logging.protect(async () => "answer", INPUT)).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(logged).toHaveBeenCalledWith("code_generation");
  });

  it("runs custom outcomes in declaration order, each without a handler blocking at its place", async () => {
    const replying = { prompt: "Copies model outputs.", handler: (ctx: OutcomeContext<string>) => ctx.respond("reply") as string };

    runtime(triggered("refund_fraud", "model_distillation"));
    const replyFirst = firewall({ outcomes: { model_distillation: replying, refund_fraud: "Fabricated refund claims." } });
    await expect(replyFirst.protect(async () => "answer", INPUT)).resolves.toBe("reply");

    runtime(triggered("refund_fraud", "model_distillation"));
    const blockFirst = firewall({ outcomes: { refund_fraud: "Fabricated refund claims.", model_distillation: replying } });
    await expect(blockFirst.protect(async () => "answer", INPUT)).rejects.toBeInstanceOf(FirewallBlockedException);
  });

  it("runs a custom outcome named constructor like any other", async () => {
    const calls = runtime(triggered("constructor"));
    const seen: string[] = [];
    const fw = firewall({
      outcomes: {
        constructor: {
          prompt: SCRAPING,
          handler: (ctx: OutcomeContext<string>, next: () => Promise<string>) => {
            seen.push(ctx.outcome);
            return next();
          },
        },
      },
    });

    await expect(fw.protect(async () => "answer", INPUT)).resolves.toBe("answer");
    expect(calls[0]!.body.outcomes).toEqual({ constructor: SCRAPING });
    expect(Object.keys(calls[0]!.body.outcomes as object)).toEqual(["constructor"]);
    expect(seen).toEqual(["constructor"]);

    runtime(triggered("scraping", "constructor"));
    const undeclared = firewall({ outcomes: { scraping: { prompt: SCRAPING, handler: (_ctx, next) => next() } } });
    await expect(undeclared.protect(async () => "answer", INPUT)).rejects.toMatchObject({
      name: "FirewallBlockedException",
    });
  });

  it("runs built-in outcomes first, then custom outcomes as declared, and joins the operation on the last next()", async () => {
    runtime(triggered("bulk_export", "scraping", "secret_exposure"));
    const seen: unknown[] = [];
    const record = (ctx: OutcomeContext<string>, next: () => Promise<string>): Promise<string> => {
      seen.push({ outcome: ctx.outcome, hook: ctx.hook, text: ctx.text, toolName: ctx.toolName, metadata: ctx.metadata });
      expect(ctx.result.outcomes).toEqual(["bulk_export", "scraping", "secret_exposure"]);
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
    expect(seen).toEqual(["secret_exposure", "scraping", "bulk_export"].map((outcome) => ({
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

  it("keeps the block when a handler returns nothing without calling next()", async () => {
    runtime(triggered("scraping"));
    const audited: string[] = [];
    const operation = vi.fn(async () => "answer");
    const fw = firewall({
      outcomes: { scraping: { prompt: SCRAPING, handler: (ctx) => { audited.push(ctx.outcome); } } },
    });

    await expect(fw.protect(operation, INPUT)).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(audited).toEqual(["scraping"]);
  });

  it("lets a handler that joined the operation recover from its failure", async () => {
    runtime(triggered("scraping"));
    const failing = (): Promise<string> => new Promise((_resolve, reject) => {
      setTimeout(() => reject(new RangeError("rate limited")), 20);
    });

    const answer = await firewall().protect<string>(failing, {
      ...INPUT,
      outcomes: {
        scraping: {
          prompt: SCRAPING,
          handler: async (_ctx, next) => {
            try {
              return await next();
            } catch {
              return "fallback";
            }
          },
        },
      },
    });

    expect(answer).toBe("fallback");
  });

  it("returns a handler's replacement although the operation fails while the handler runs", async () => {
    runtime(triggered("scraping"));
    const failing = (): Promise<string> => new Promise((_resolve, reject) => {
      setTimeout(() => reject(new RangeError("rate limited")), 10);
    });

    const answer = await firewall().protect<string>(failing, {
      ...INPUT,
      outcomes: {
        scraping: {
          prompt: SCRAPING,
          handler: async () => {
            await new Promise((resolve) => setTimeout(resolve, 30));
            return "manual review";
          },
        },
      },
    });

    expect(answer).toBe("manual review");
  });

  it("runs no handler once the operation has failed before its verdict", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
      return new Response(JSON.stringify(triggered("scraping").body));
    }));
    const handler = vi.fn((_ctx: OutcomeContext<string>, next: () => Promise<string>) => next());

    await expect(firewall().protect<string>(async () => { throw new RangeError("failed"); }, {
      ...INPUT,
      outcomes: { scraping: { prompt: SCRAPING, handler } },
    })).rejects.toBeInstanceOf(RangeError);
    await new Promise((resolve) => setTimeout(resolve, 40));

    expect(handler).not.toHaveBeenCalled();
  });

  it("refuses a next() called after its handler returned", async () => {
    runtime(triggered("scraping"));
    let late: (() => Promise<string>) | undefined;
    const operation = vi.fn(async () => "answer");

    await expect(firewall().protect<string>(operation, {
      ...INPUT,
      outcomes: { scraping: { prompt: SCRAPING, handler: (_ctx, next) => { late = next; } } },
    })).rejects.toBeInstanceOf(FirewallBlockedException);

    expect(() => late!()).toThrow(FirewallMiddlewareError);
  });

  it("returns what a client rule's handler responds with from protect()", async () => {
    runtime(triggered("scraping"));
    const fw = firewall({ outcomes: { scraping: { prompt: SCRAPING, handler: (ctx) => ctx.respond("Not available.") } } });

    await expect(fw.protect(async () => "answer", INPUT)).resolves.toBe("Not available.");
  });

  it("checks the output of a result a handler returned after joining the operation", async () => {
    const calls = runtime(triggered("tagging"), triggered("secret_exposure"));
    const operation = vi.fn(async (_signal: AbortSignal) => ({ text: "the secret is hunter2" }));

    const tagged = firewall().protect(operation, {
      ...INPUT,
      output: (result) => result.text,
      outcomes: {
        tagging: { prompt: "Needs a tag.", handler: async (_ctx, next) => ({ ...(await next()), tagged: true }) },
      },
    });

    await expect(tagged).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(calls).toHaveLength(2);
    expect(operation.mock.calls[0]![0].aborted).toBe(false);
  });

  it("types a handler that awaits next() and returns nothing for a typed operation", async () => {
    runtime(triggered("scraping"));

    const answer = await firewall().protect<string>(async () => "done", {
      ...INPUT,
      outcomes: { scraping: { prompt: SCRAPING, handler: async (_ctx, next) => { await next(); } } },
    });

    expect(answer).toBe("done");
  });

  it("settles the outcomes a handler started and then replaced", async () => {
    runtime(triggered("scraping", "bulk_export"));
    const fw = firewall({
      outcomes: {
        scraping: { prompt: SCRAPING, handler: (_ctx, next) => { void next(); return "replaced"; } },
        bulk_export: { prompt: EXPORT, handler: (ctx) => ctx.block() },
      },
    });

    await expect(fw.protect(async () => "answer", INPUT)).resolves.toBe("replaced");
    await new Promise((resolve) => setTimeout(resolve, 0));
  });

  it("lets a later outcome's handler block after an earlier one continued", async () => {
    runtime(triggered("scraping", "bulk_export"));
    const fw = firewall({
      outcomes: {
        scraping: { prompt: SCRAPING, handler: (_ctx, next) => next() },
        bulk_export: { prompt: EXPORT, handler: (ctx) => ctx.block() },
      },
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
      ).rejects.toThrow(/not a usable outcome slug/);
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

  it("blocks an unhandled primary outcome that the verdict's list leaves out, before any handler runs", async () => {
    runtime(verdict(blocked({ outcome: "secret_exposure", outcomes: ["refund_fraud"] })));
    const handler = vi.fn((_ctx: OutcomeContext<string>, next: () => Promise<string>) => next());
    const fw = firewall({ outcomes: { refund_fraud: { prompt: "Refunds an order twice.", handler } } });

    await expect(fw.protect(async () => "answer", INPUT)).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(handler).not.toHaveBeenCalled();

    runtime(verdict(blocked({ outcome: "", outcomes: ["refund_fraud"] })));
    await expect(fw.protect(async () => "answer", INPUT)).resolves.toBe("answer");
    expect(handler).toHaveBeenCalledOnce();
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
    const outcomes = { Scraping: SCRAPING };

    expect(() => firewall().asMiddleware({ outcomes })).toThrow("not a usable outcome slug");
    expect(() => createMiddlewareV4(firewall(), { outcomes })).toThrow("not a usable outcome slug");
    expect(() => createDeepAgentsMiddleware(firewall(), { outcomes })).toThrow("not a usable outcome slug");
    await expect(createLangChainHandler(firewall(), { outcomes })).rejects.toThrow("not a usable outcome slug");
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

  it("does not fail open in LangChain or Deep Agents when the tenant is not entitled to custom outcomes", async () => {
    const refused = { status: 422, body: { detail: "this tenant is not entitled to per-request custom outcomes" } };
    runtime(refused);
    const logger = vi.fn();
    const handler = await createLangChainHandler(firewall(), { outcomes: { scraping: SCRAPING }, failOpen: true, logger });

    await expect(handler.handleLLMStart?.({} as never, ["hello"], "run-1"))
      .rejects.toBeInstanceOf(OutcomesCompatibilityError);
    expect(logger).not.toHaveBeenCalled();

    runtime(refused);
    const middleware = createDeepAgentsMiddleware(firewall(), { outcomes: { scraping: SCRAPING }, failOpen: true });
    const messages = [new HumanMessage("hello")];
    const model = vi.fn();

    await expect(middleware.wrapModelCall!({ messages, state: { messages }, runtime: {} } as never, model as never))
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
    const blocks: OutcomeHandler<any> = (ctx) => ctx.block();
    const continues: OutcomeHandler<any> = (_ctx, next) => next();
    const handled = (handler: OutcomeHandler<any>) => firewall().outcomesHash(input, { scraping: { prompt: SCRAPING, handler } });
    expect(await handled(blocks)).toBe(await handled(blocks));
    expect(await handled(blocks)).not.toBe(await handled(continues));
    expect(await verdictKey(message, "thread", "block", Promise.resolve(none)))
      .toBe(await verdictKey(message, "thread", "block"));
    expect(await verdictKey(message, "thread", "block", Promise.resolve(client)))
      .not.toBe(await verdictKey(message, "thread", "block"));
    expect(await verdictKey(message, "thread", "block", Promise.reject(new Error("no hashing")))).toBeUndefined();
  });
});

describe("review follow-ups from 2026-12-10", () => {
  it.each([{ scraping: 0.9 }, "scraping", [1]])(
    "reads a malformed outcomes field %j as unevaluated outcomes when outcomes were sent, and ignores it otherwise",
    async (outcomes) => {
      runtime({ body: decisions(blocked({ outcome: "secret_exposure", outcomes })) });

      const sent = await firewall({ outcomes: { scraping: SCRAPING } }).classify("event").catch((caught: unknown) => caught);
      const plain = await firewall().classify("event");

      expect(sent).toBeInstanceOf(OutcomesCompatibilityError);
      expect(plain.action).toBe("block");
      expect(plain.outcome).toBeUndefined();
      expect(plain.outcomes).toBeUndefined();
    },
  );

  it("blocks when a malformed outcomes field is ignored, though the primary outcome's handler would continue", async () => {
    runtime({ body: decisions(blocked({ outcome: "prompt_attack", outcomes: { prompt_attack: 1, tenant_default: 1 } })) });
    const fw = firewall({ outcomes: { prompt_attack: { handler: (_ctx, next) => next() } } });

    await expect(fw.protect(async () => "answer", { text: "event", hook: HookLabel.USER_INPUT }))
      .rejects.toBeInstanceOf(FirewallBlockedException);
  });

  it("refuses ctx.respond() with nothing on every surface", async () => {
    runtime(triggered("scraping"));
    const respondsWithNothing = { scraping: { prompt: SCRAPING, handler: (ctx: { respond: (content: unknown) => unknown }) => ctx.respond(undefined) } };

    const protectedCall = await firewall({ outcomes: respondsWithNothing as never })
      .protect(async () => "answer", { text: "event", hook: HookLabel.USER_INPUT })
      .catch((caught: unknown) => caught);
    const handler = await createLangChainHandler(firewall(), { outcomes: respondsWithNothing as never });
    const callback = await handler
      .handleChatModelStart!({} as never, [[new HumanMessage("event")]], "00000000-0000-4000-8000-000000000001")
      .catch((caught: unknown) => caught);

    const vercel = await firewall().asMiddleware({ outcomes: respondsWithNothing as never, scanOutput: false })
      .wrapGenerate({ params: { prompt: [{ role: "user", content: "event" }] }, doGenerate: async () => ({ text: "answer" }) } as never)
      .catch((caught: unknown) => caught);

    expect(protectedCall).toBeInstanceOf(FirewallMiddlewareError);
    expect(callback).toBeInstanceOf(FirewallMiddlewareError);
    expect(vercel).toBeInstanceOf(FirewallMiddlewareError);
  });

  it("treats outcomes: null like no outcomes", async () => {
    const calls = runtime(CLEAN);

    const fw = firewall({ outcomes: null as never });
    await fw.classify("event", { outcomes: null as never });

    expect(calls[0]!.body).not.toHaveProperty("outcomes");
  });
});
