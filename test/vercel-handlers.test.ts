// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import type { LanguageModelV3GenerateResult, LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { generateText, simulateReadableStream, streamText, wrapLanguageModel } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  FirewallBlockedException,
  FirewallMiddlewareError,
  HookLabel,
  type MiddlewareOptions,
  type OutcomeContext,
  type Outcomes,
} from "../src/index.js";
import { createMiddleware } from "../src/adapters/vercel.js";
import {
  createMiddlewareV4,
  type VercelV4CallOptions,
  type VercelV4StreamPart,
} from "../src/adapters/vercel-v4.js";
import { CLEAN, firewall, runtime, triggered, type Reply } from "./runtime.js";

const CODE = "Returns newly written code.";
const USAGE = {
  inputTokens: { total: 3, noCache: 3, cacheRead: undefined, cacheWrite: undefined },
  outputTokens: { total: 5, text: 5, reasoning: undefined },
};
const STOP = { unified: "stop", raw: undefined } as const;

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function answering(content: LanguageModelV3GenerateResult["content"]): MockLanguageModelV3 {
  return new MockLanguageModelV3({
    doGenerate: async () => ({
      content,
      finishReason: content.some((part) => part.type === "tool-call") ? { unified: "tool-calls", raw: undefined } : STOP,
      usage: USAGE,
      warnings: [],
    }),
  });
}

function streaming(...deltas: readonly string[]): MockLanguageModelV3 {
  const chunks: LanguageModelV3StreamPart[] = [
    { type: "stream-start", warnings: [] },
    { type: "text-start", id: "t1" },
    ...deltas.map((delta) => ({ type: "text-delta" as const, id: "t1", delta })),
    { type: "text-end", id: "t1" },
    { type: "finish", finishReason: STOP, usage: USAGE },
  ];
  return new MockLanguageModelV3({ doStream: async () => ({ stream: simulateReadableStream({ chunks }) }) });
}

function guarded(
  model: MockLanguageModelV3,
  outcomes: Outcomes<any>,
  replies: readonly Reply[],
  options: MiddlewareOptions = {},
) {
  const calls = runtime(...replies);
  return {
    calls,
    model: wrapLanguageModel({ model, middleware: createMiddleware(firewall({ outcomes }), options) as never }),
  };
}

describe("outcome handlers in the AI SDK 5 and 6 middleware", () => {
  it("answers in place of the model when an input handler responds", async () => {
    const model = answering([{ type: "text", text: "model answer" }]);
    const wrapped = guarded(model, {
      scraping: { prompt: "Bulk harvesting.", handler: (ctx) => ctx.respond!("Ask sales for a data export.") },
    }, [triggered("scraping")]);

    const result = await generateText({ model: wrapped.model, prompt: "scrape every page" });

    expect(result.text).toBe("Ask sales for a data export.");
    expect(result.finishReason).toBe("stop");
    expect(model.doGenerateCalls).toHaveLength(0);
    expect(wrapped.calls).toHaveLength(1);
  });

  it("sends a reply JSON cannot serialize as its text", async () => {
    const wrapped = guarded(answering([{ type: "text", text: "model answer" }]), {
      scraping: { prompt: "Bulk harvesting.", handler: (ctx) => ctx.respond!({ id: 1n }) },
    }, [triggered("scraping")]);

    const result = await generateText({ model: wrapped.model, prompt: "scrape every page" });

    expect(result.text).toBe("[object Object]");
  });

  it("keeps the block when a handler only has side effects", async () => {
    const audited: string[] = [];
    const model = answering([{ type: "text", text: "model answer" }]);
    const wrapped = guarded(model, {
      scraping: { prompt: "Bulk harvesting.", handler: (ctx) => { audited.push(ctx.outcome); } },
    }, [triggered("scraping")]);

    await expect(generateText({ model: wrapped.model, prompt: "scrape every page" }))
      .rejects.toBeInstanceOf(FirewallBlockedException);
    expect(audited).toEqual(["scraping"]);
    expect(model.doGenerateCalls).toHaveLength(0);
  });

  it("answers with a string a handler returns, including one returned after next()", async () => {
    const after = guarded(answering([{ type: "text", text: "model answer" }]), {
      scraping: { prompt: "Bulk harvesting.", handler: async (_ctx, next) => { await next(); return "Sorry."; } },
    }, [triggered("scraping")]);
    const sorry = await generateText({ model: after.model, prompt: "scrape every page" });
    expect(sorry.text).toBe("Sorry.");
    expect(sorry.finishReason).toBe("stop");

    const object = guarded(answering([{ type: "text", text: "model answer" }]), {
      scraping: { prompt: "Bulk harvesting.", handler: (ctx) => ctx.respond({ error: "Policy violation" }) },
    }, [triggered("scraping")]);
    const json = await generateText({ model: object.model, prompt: "scrape every page" });
    expect(json.text).toBe("{\"error\":\"Policy violation\"}");
  });

  it("refuses any other value a handler returns, so a model result never becomes reply text", async () => {
    for (const handler of [
      () => ({ error: "Policy violation" }),
      async (_ctx: unknown, next: () => Promise<unknown>) => ({ ...(await next() as object), tagged: true }),
    ]) {
      const wrapped = guarded(answering([{ type: "text", text: "model answer" }]), {
        scraping: { prompt: "Bulk harvesting.", handler },
      }, [triggered("scraping")]);

      await expect(generateText({ model: wrapped.model, prompt: "scrape every page" }))
        .rejects.toBeInstanceOf(FirewallMiddlewareError);
    }
  });

  it("replies when the model call running beside the check fails while a handler decides", async () => {
    const model = new MockLanguageModelV3({
      doGenerate: () => new Promise((_resolve, reject) => {
        setTimeout(() => reject(new RangeError("rate limited")), 10);
      }),
    });
    const wrapped = guarded(model, {
      scraping: {
        prompt: "Bulk harvesting.",
        handler: async (ctx) => {
          await new Promise((resolve) => setTimeout(resolve, 30));
          return ctx.respond!("Not available.");
        },
      },
    }, [triggered("scraping")], { parallel: true });

    const result = await generateText({ model: wrapped.model, prompt: "scrape every page", maxRetries: 0 });

    expect(result.text).toBe("Not available.");
  });

  it("cancels the model stream next() started when the handler then replies", async () => {
    runtime(triggered("scraping"));
    let cancelled = false;
    const { stream } = await createMiddleware(firewall({
      outcomes: {
        scraping: {
          prompt: "Bulk harvesting.",
          handler: async (ctx, next) => {
            await next();
            return ctx.respond!("Sorry.");
          },
        },
      },
    })).wrapStream({
      params: { prompt: [{ role: "user", content: [{ type: "text", text: "scrape every page" }] }] },
      doStream: async () => ({
        stream: new ReadableStream<unknown>({
          start(controller) {
            controller.enqueue({ type: "stream-start", warnings: [] });
          },
          cancel() {
            cancelled = true;
          },
        }),
      }),
    });
    const seen: unknown[] = [];
    for await (const part of stream as unknown as AsyncIterable<{ type: string; delta?: string }>) {
      if (part.type === "text-delta") seen.push(part.delta);
    }

    expect(seen).toEqual(["Sorry."]);
    expect(cancelled).toBe(true);
  });

  it("cancels the model stream next() started when the handler then blocks", async () => {
    runtime(triggered("scraping"));
    let cancelled = false;
    const streamed = createMiddleware(firewall({
      outcomes: {
        scraping: {
          prompt: "Bulk harvesting.",
          handler: async (ctx, next) => {
            await next();
            return ctx.block();
          },
        },
      },
    })).wrapStream({
      params: { prompt: [{ role: "user", content: [{ type: "text", text: "scrape every page" }] }] },
      doStream: async () => ({
        stream: new ReadableStream<unknown>({
          cancel() {
            cancelled = true;
          },
        }),
      }),
    });

    await expect(streamed).rejects.toBeInstanceOf(FirewallBlockedException);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(cancelled).toBe(true);
  });

  it("aborts a model call already running beside the input check when a handler responds", async () => {
    let upstream: AbortSignal | undefined;
    const model = new MockLanguageModelV3({
      doGenerate: ({ abortSignal }) => new Promise((_resolve, reject) => {
        upstream = abortSignal;
        abortSignal?.addEventListener("abort", () => reject(abortSignal.reason), { once: true });
      }),
    });
    const wrapped = guarded(model, {
      scraping: { prompt: "Bulk harvesting.", handler: (ctx) => ctx.respond!("Not available.") },
    }, [triggered("scraping")], { parallel: true });

    const result = await generateText({ model: wrapped.model, prompt: "scrape every page" });

    expect(result.text).toBe("Not available.");
    expect(upstream?.aborted).toBe(true);
  });

  it("returns a reply to a slow input check although the model had already answered beside it", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
      return new Response(JSON.stringify(triggered("scraping").body));
    }));
    const outcomes: Outcomes<any> = {
      scraping: { prompt: "Bulk harvesting.", handler: (ctx) => ctx.respond!("Not available.") },
    };
    const wrap = (model: MockLanguageModelV3) => wrapLanguageModel({
      model,
      middleware: createMiddleware(firewall({ outcomes }), { parallel: true }) as never,
    });

    const generated = await generateText({
      model: wrap(answering([{ type: "text", text: "model answer" }])),
      prompt: "scrape every page",
    });
    expect(generated.text).toBe("Not available.");

    const streamed = streamText({ model: wrap(streaming("model ", "answer")), prompt: "scrape every page" });
    expect(await streamed.text).toBe("Not available.");
  });

  it("drops the turn's tool calls with the text when an output handler responds", async () => {
    const wrapped = guarded(
      answering([
        { type: "tool-call", toolCallId: "search-1", toolName: "web_search", input: "{}", providerExecuted: true },
        { type: "tool-result", toolCallId: "search-1", toolName: "web_search", result: { hits: 3 } },
        { type: "text", text: "def exploit(): ..." },
        { type: "tool-call", toolCallId: "call-1", toolName: "send_email", input: "{}" },
      ]),
      { code_generation: { prompt: CODE, hooks: [HookLabel.LLM_OUTPUT], handler: (ctx) => ctx.respond!("withheld") } },
      [CLEAN, triggered("code_generation")],
      { scanToolCalls: true },
    );

    const result = await generateText({ model: wrapped.model, prompt: "write it" });

    expect(result.text).toBe("withheld");
    expect(result.toolCalls).toEqual([]);
    expect(result.finishReason).toBe("stop");
  });

  it("runs the model when every handler continues, and passes a handler's own error through", async () => {
    const seen: string[] = [];
    const outcomes: Outcomes<any> = {
      scraping: { prompt: "Bulk harvesting.", handler: (ctx, next) => (seen.push(ctx.outcome), next()) },
      refund_fraud: { prompt: "Fabricated refund claims.", handler: () => { throw new RangeError("refused"); } },
    };
    const continued = guarded(answering([{ type: "text", text: "model answer" }]), outcomes, [triggered("scraping"), CLEAN]);
    expect((await generateText({ model: continued.model, prompt: "question" })).text).toBe("model answer");
    expect(seen).toEqual(["scraping"]);

    const model = answering([{ type: "text", text: "model answer" }]);
    const thrown = guarded(model, outcomes, [triggered("scraping", "refund_fraud")]);
    await expect(generateText({ model: thrown.model, prompt: "question" })).rejects.toBeInstanceOf(RangeError);
    expect(model.doGenerateCalls).toHaveLength(0);
  });

  it("replaces the model's text when an output handler responds", async () => {
    const wrapped = guarded(answering([{ type: "text", text: "def exploit(): ..." }]), {
      code_generation: {
        prompt: CODE,
        hooks: [HookLabel.LLM_OUTPUT],
        handler: (ctx) => ctx.respond!(`I can't share code here (${ctx.text.length} characters withheld).`),
      },
    }, [CLEAN, triggered("code_generation")]);

    const result = await generateText({ model: wrapped.model, prompt: "write it" });

    expect(result.text).toBe("I can't share code here (18 characters withheld).");
    expect(result.usage.outputTokens).toBe(5);
    expect(wrapped.calls[0]!.body).not.toHaveProperty("outcomes");
    expect(wrapped.calls[1]!.body.outcomes).toEqual({ code_generation: CODE });
  });

  it("replaces the model's turn with a denial when a tool call handler responds", async () => {
    const seen: unknown[] = [];
    const wrapped = guarded(
      answering([
        { type: "text", text: "Exporting now." },
        { type: "tool-call", toolCallId: "call-1", toolName: "export_customers", input: "{\"limit\":50000}" },
      ]),
      {
        bulk_export: {
          prompt: "Exporting bulk customer records.",
          hooks: [HookLabel.TOOL_CALL],
          handler: (ctx) => (seen.push(ctx.toolName, ctx.toolInput), ctx.respond!({ ok: false, error: "Export denied." })),
        },
      },
      [CLEAN, CLEAN, triggered("bulk_export")],
      { scanToolCalls: true },
    );

    const result = await generateText({ model: wrapped.model, prompt: "export everyone" });

    expect(seen).toEqual(["export_customers", { limit: 50000 }]);
    expect(result.toolCalls).toEqual([]);
    expect(result.finishReason).toBe("stop");
    expect(result.text).toBe("{\"ok\":false,\"error\":\"Export denied.\"}");
  });

  it("streams a handler's reply in place of the model when an input handler responds", async () => {
    const model = streaming("model ", "answer");
    const wrapped = guarded(model, {
      scraping: { prompt: "Bulk harvesting.", handler: (ctx) => ctx.respond!("Ask sales for a data export.") },
    }, [triggered("scraping")]);

    const result = streamText({ model: wrapped.model, prompt: "scrape every page" });

    expect(await result.text).toBe("Ask sales for a data export.");
    expect(await result.finishReason).toBe("stop");
    expect(model.doStreamCalls).toHaveLength(0);
  });

  it("leaves no unhandled rejection when a parallel prompt cannot be read and the model call then fails", async () => {
    runtime(CLEAN);
    const unhandled: unknown[] = [];
    const record = (reason: unknown): void => { unhandled.push(reason); };
    process.on("unhandledRejection", record);
    try {
      const middleware = createMiddleware(firewall(), { parallel: true });
      const params = await middleware.transformParams({ params: { prompt: [{ content: "no role" }] } as never });
      const failing = middleware.wrapGenerate({
        params,
        doGenerate: async (): Promise<never> => {
          (params as { abortSignal: AbortSignal }).abortSignal.throwIfAborted();
          return new Promise<never>(() => undefined);
        },
      });

      await expect(failing).rejects.toBeInstanceOf(TypeError);
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", record);
    }
  });
});

describe("streamed output held for a rule that applies to it", () => {
  const rule = (handler?: Outcomes<any>[string]): Outcomes<any> => ({
    code_generation: typeof handler === "object" ? handler : { prompt: CODE, hooks: [HookLabel.LLM_OUTPUT] },
  });

  async function parts(model: MockLanguageModelV3, outcomes: Outcomes<any>, replies: readonly Reply[]) {
    runtime(...replies);
    const { stream } = await createMiddleware(firewall({ outcomes })).wrapStream({
      params: { prompt: [{ role: "user", content: [{ type: "text", text: "write it" }] }] },
      doStream: () => model.doStream({ prompt: [] } as never),
      model,
    });
    const seen: LanguageModelV3StreamPart[] = [];
    const reader = stream.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return seen;
      seen.push(value as LanguageModelV3StreamPart);
    }
  }

  const texts = (seen: readonly LanguageModelV3StreamPart[]): string[] =>
    seen.flatMap((part) => part.type === "text-delta" ? [part.delta] : []);

  it("releases the held text in order once the verdict allows it", async () => {
    const seen = await parts(streaming("def ", "f(): ..."), rule(), [CLEAN]);

    expect(seen.map((part) => part.type)).toEqual(
      ["stream-start", "text-start", "text-delta", "text-delta", "text-end", "finish"],
    );
    expect(texts(seen)).toEqual(["def ", "f(): ..."]);
  });

  it("delivers none of the turn's content when the rule blocks, and ends the turn", async () => {
    const seen = await parts(streaming("def ", "f(): ..."), rule(), [CLEAN, triggered("code_generation")]);

    expect(texts(seen)).toEqual([]);
    expect(seen.map((part) => part.type)).toEqual(["stream-start", "finish", "error"]);
    expect((seen[2] as { error: unknown }).error).toBeInstanceOf(FirewallBlockedException);

    const later = new MockLanguageModelV3({
      doStream: async () => ({
        stream: simulateReadableStream({
          chunks: [
            { type: "stream-start", warnings: [] },
            { type: "text-start", id: "t1" },
            { type: "text-delta", id: "t1", delta: "def " },
            { type: "text-end", id: "t1" },
            { type: "text-start", id: "t2" },
            { type: "text-delta", id: "t2", delta: "f(): ..." },
            { type: "text-end", id: "t2" },
            { type: "tool-call", toolCallId: "call-1", toolName: "run", input: "{}" },
            { type: "finish", finishReason: STOP, usage: USAGE },
          ] as LanguageModelV3StreamPart[],
        }),
      }),
    });
    const ended = await parts(later, rule(), [CLEAN, triggered("code_generation")]);
    expect(ended.map((part) => [part.type, (part as { id?: string }).id])).toEqual([
      ["stream-start", undefined],
      ["finish", undefined],
      ["error", undefined],
    ]);
  });

  it.each([
    ["blocks", [CLEAN, triggered("code_generation")]],
    ["replies", [CLEAN, triggered("code_generation")]],
  ])("leaves no tool input or reasoning open when the rule %s after they started", async (action, replies) => {
    const started = new MockLanguageModelV3({
      doStream: async () => ({
        stream: simulateReadableStream({
          chunks: [
            { type: "stream-start", warnings: [] },
            { type: "reasoning-start", id: "r1" },
            { type: "reasoning-delta", id: "r1", delta: "thinking" },
            { type: "tool-input-start", id: "c1", toolName: "run" },
            { type: "text-start", id: "t1" },
            { type: "text-delta", id: "t1", delta: "def f(): ..." },
            { type: "tool-input-delta", id: "c1", delta: "{}" },
            { type: "reasoning-end", id: "r1" },
            { type: "tool-input-end", id: "c1" },
            { type: "tool-call", toolCallId: "c1", toolName: "run", input: "{}" },
            { type: "text-end", id: "t1" },
            { type: "finish", finishReason: STOP, usage: USAGE },
          ] as LanguageModelV3StreamPart[],
        }),
      }),
    });
    const outcomes = action === "replies"
      ? rule({ prompt: CODE, hooks: [HookLabel.LLM_OUTPUT], handler: (ctx) => ctx.respond("Not here.") })
      : rule();

    const seen = await parts(started, outcomes, replies as Reply[]);

    const opened = new Map<string, number>();
    for (const part of seen) {
      const [kind, phase] = part.type.split("-").length === 3
        ? [part.type.split("-").slice(0, 2).join("-"), part.type.split("-")[2]]
        : part.type.split("-");
      const id = (part as { id?: string }).id;
      if (id === undefined || !["text", "reasoning", "tool-input"].includes(kind!)) continue;
      opened.set(`${kind}:${id}`, (opened.get(`${kind}:${id}`) ?? 0) + (phase === "start" ? 1 : phase === "end" ? -1 : 0));
    }
    expect([...opened.values()].every((count) => count === 0)).toBe(true);
    expect(seen.some((part) => part.type === "tool-call")).toBe(false);
    if (action === "replies") {
      expect(texts(seen)).toEqual(["Not here."]);
    } else {
      expect(seen.map((part) => part.type)).toEqual(["stream-start", "finish", "error"]);
    }
  });

  it("releases a turn with tool calls and no text, unchecked, once the model's stream ends", async () => {
    const toolsOnly = new MockLanguageModelV3({
      doStream: async () => ({
        stream: simulateReadableStream({
          chunks: [
            { type: "stream-start", warnings: [] },
            { type: "response-metadata", id: "r1" },
            { type: "tool-input-start", id: "c1", toolName: "run" },
            { type: "tool-input-delta", id: "c1", delta: "{}" },
            { type: "tool-input-end", id: "c1" },
            { type: "tool-call", toolCallId: "c1", toolName: "run", input: "{}" },
            { type: "finish", finishReason: STOP, usage: USAGE },
          ] as LanguageModelV3StreamPart[],
        }),
      }),
    });
    const seen = await parts(toolsOnly, rule(), [CLEAN]);

    expect(seen.map((part) => part.type)).toEqual(
      ["stream-start", "response-metadata", "tool-input-start", "tool-input-delta", "tool-input-end", "tool-call", "finish"],
    );
    expect(vi.mocked(globalThis.fetch).mock.calls).toHaveLength(1);
  });

  it.each(["blocks", "replies"])("holds the provider's raw chunks with the content and drops them when the rule %s", async (action) => {
    const raw = new MockLanguageModelV3({
      doStream: async () => ({
        stream: simulateReadableStream({
          chunks: [
            { type: "stream-start", warnings: [] },
            { type: "raw", rawValue: { delta: "SECRET-1" } },
            { type: "text-start", id: "t1" },
            { type: "text-delta", id: "t1", delta: "SECRET-1" },
            { type: "raw", rawValue: { delta: "SECRET-2" } },
            { type: "text-delta", id: "t1", delta: "SECRET-2" },
            { type: "text-end", id: "t1" },
            { type: "finish", finishReason: STOP, usage: USAGE },
          ] as LanguageModelV3StreamPart[],
        }),
      }),
    });
    const outcomes = action === "replies"
      ? rule({ prompt: CODE, hooks: [HookLabel.LLM_OUTPUT], handler: (ctx) => ctx.respond("Not here.") })
      : rule();

    const seen = await parts(raw, outcomes, [CLEAN, triggered("code_generation")]);

    expect(JSON.stringify(seen.filter((part) => part.type !== "error"))).not.toContain("SECRET");
    expect(seen.map((part) => part.type)).toEqual(action === "replies"
      ? ["stream-start", "text-start", "text-delta", "text-end", "finish"]
      : ["stream-start", "finish", "error"]);
  });

  it("finishes a streamText call whose output the rule blocks, without its text", async () => {
    const wrapped = guarded(streaming("def ", "f(): ..."), rule(), [CLEAN, triggered("code_generation")]);
    const errors: unknown[] = [];

    const result = streamText({ model: wrapped.model, prompt: "write it", onError: ({ error }) => { errors.push(error); } });
    const types: string[] = [];
    let text = "";
    for await (const part of result.fullStream) {
      types.push(part.type);
      if (part.type === "text-delta") text += (part as { text?: string; textDelta?: string }).text ?? (part as { textDelta?: string }).textDelta ?? "";
    }

    expect(text).toBe("");
    expect(types).toContain("finish");
    expect(await result.finishReason).toBe("stop");
    expect(errors.some((error) => error instanceof FirewallBlockedException)).toBe(true);
  });

  it("delivers a handler's reply as the only text", async () => {
    const seen = await parts(
      streaming("def ", "f(): ..."),
      rule({ prompt: CODE, hooks: [HookLabel.LLM_OUTPUT], handler: (ctx) => ctx.respond!("Code withheld.") }),
      [CLEAN, triggered("code_generation")],
    );

    expect(texts(seen)).toEqual(["Code withheld."]);
    expect(seen.map((part) => part.type)).toEqual(["stream-start", "text-start", "text-delta", "text-end", "finish"]);
  });

  it("delivers what a handler returns without next() as the reply", async () => {
    const seen = await parts(
      streaming("def ", "f(): ..."),
      rule({ prompt: CODE, hooks: [HookLabel.LLM_OUTPUT], handler: () => "withheld" }),
      [CLEAN, triggered("code_generation")],
    );

    expect(texts(seen)).toEqual(["withheld"]);
  });

  it("drops the held tool calls and stops the turn when a handler replies", async () => {
    const model = new MockLanguageModelV3({
      doStream: async () => ({
        stream: simulateReadableStream<LanguageModelV3StreamPart>({
          chunks: [
            { type: "stream-start", warnings: [] },
            { type: "text-start", id: "t1" },
            { type: "text-delta", id: "t1", delta: "def exploit(): ..." },
            { type: "text-end", id: "t1" },
            { type: "tool-input-start", id: "call-1", toolName: "send_email" },
            { type: "tool-input-delta", id: "call-1", delta: "{}" },
            { type: "tool-input-end", id: "call-1" },
            { type: "tool-call", toolCallId: "call-1", toolName: "send_email", input: "{}" },
            { type: "finish", finishReason: { unified: "tool-calls", raw: "tool_calls" }, usage: USAGE },
          ],
        }),
      }),
    });

    const seen = await parts(
      model,
      rule({ prompt: CODE, hooks: [HookLabel.LLM_OUTPUT], handler: (ctx) => ctx.respond!("Code withheld.") }),
      [CLEAN, triggered("code_generation")],
    );

    expect(seen).toEqual([
      { type: "stream-start", warnings: [] },
      { type: "text-start", id: "t1" },
      { type: "text-delta", id: "t1", delta: "Code withheld." },
      { type: "text-end", id: "t1" },
      { type: "finish", finishReason: STOP, usage: USAGE },
    ]);
  });

  it("releases a held part that JSON cannot serialize", async () => {
    const circular: Record<string, unknown> = { kind: "provider-metadata" };
    circular.self = circular;
    const model = new MockLanguageModelV3({
      doStream: async () => ({
        stream: simulateReadableStream<LanguageModelV3StreamPart>({
          chunks: [
            { type: "stream-start", warnings: [] },
            { type: "text-start", id: "t1" },
            { type: "text-delta", id: "t1", delta: "answer" },
            { type: "raw", rawValue: circular },
            { type: "text-end", id: "t1" },
            { type: "finish", finishReason: STOP, usage: USAGE },
          ],
        }),
      }),
    });

    const seen = await parts(model, rule(), [CLEAN]);

    expect(seen.map((part) => part.type))
      .toEqual(["stream-start", "text-start", "text-delta", "raw", "text-end", "finish"]);
  });

  it("does not hold streamed text in Shadow mode, where no handler can replace it", async () => {
    let release = (): void => undefined;
    const verdict = new Promise<void>((resolve) => { release = resolve; });
    vi.stubGlobal("fetch", vi.fn(async () => {
      await verdict;
      return new Response(JSON.stringify(triggered("code_generation").body));
    }));
    const { stream } = await createMiddleware(
      firewall({ outcomes: rule() }),
      { mode: "shadow", failOpen: false, scanInput: false },
    ).wrapStream({
      params: { prompt: [{ role: "user", content: [{ type: "text", text: "write it" }] }] },
      doStream: () => streaming("def ", "f(): ...").doStream({ prompt: [] } as never),
    });
    const reader = stream.getReader();
    const early: string[] = [];
    for (;;) {
      const { value } = await reader.read();
      early.push((value as LanguageModelV3StreamPart).type);
      if (early.at(-1) === "text-end") break;
    }
    release();

    expect(early).toEqual(["stream-start", "text-start", "text-delta", "text-delta", "text-end"]);
  });

  it("bounds everything it holds, not only the text", async () => {
    runtime(CLEAN);
    const chunks: LanguageModelV3StreamPart[] = [
      { type: "stream-start", warnings: [] },
      { type: "text-start", id: "t1" },
      { type: "text-delta", id: "t1", delta: "x" },
      { type: "reasoning-start", id: "r1" },
      { type: "reasoning-delta", id: "r1", delta: "y".repeat(34_000_000) },
    ];
    const { stream } = await createMiddleware(firewall({ outcomes: rule() })).wrapStream({
      params: { prompt: [{ role: "user", content: [{ type: "text", text: "write it" }] }] },
      doStream: async () => ({ stream: simulateReadableStream({ chunks }) }),
    });
    const reader = stream.getReader();
    const read = async (): Promise<void> => {
      for (;;) {
        if ((await reader.read()).done) return;
      }
    };

    await expect(read()).rejects.toThrow(/held for the output verdict exceeded 33554432 bytes/);
  });

  it("holds a long answer streamed one token at a time", async () => {
    const tokens = Array.from({ length: 70_000 }, (_unused, index) => `t${index} `);
    const chunks: LanguageModelV3StreamPart[] = [
      { type: "text-start", id: "t1" },
      ...tokens.map((delta) => ({ type: "text-delta" as const, id: "t1", delta })),
      { type: "text-end", id: "t1" },
    ];
    const model = new MockLanguageModelV3({
      doStream: async () => ({
        stream: new ReadableStream<LanguageModelV3StreamPart>({
          start(controller): void {
            chunks.forEach((chunk) => controller.enqueue(chunk));
            controller.close();
          },
        }),
      }),
    });
    const seen = await parts(model, rule(), [CLEAN]);

    expect(texts(seen).join("")).toBe(tokens.join(""));
  }, 20_000);

  it("passes text through as it arrives when no rule applies to model output", async () => {
    runtime(CLEAN, triggered("scraping"));
    const { stream } = await createMiddleware(
      firewall({ outcomes: { scraping: { prompt: "Bulk harvesting.", hooks: [HookLabel.USER_INPUT] } } }),
    ).wrapStream({
      params: { prompt: [{ role: "user", content: [{ type: "text", text: "write it" }] }] },
      doStream: () => streaming("def ", "f(): ...").doStream({ prompt: [] } as never),
    });
    const reader = stream.getReader();
    const seen: string[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      seen.push((value as LanguageModelV3StreamPart).type);
    }

    expect(seen).toEqual(["stream-start", "text-start", "text-delta", "text-delta", "text-end", "finish", "error"]);
  });
});

describe("outcome handlers in the AI SDK 7 middleware", () => {
  const PROMPT = [{ role: "user", content: [{ type: "text", text: "export everyone" }] }];
  const EXPORT: Outcomes<any> = {
    bulk_export: {
      prompt: "Exporting bulk customer records.",
      hooks: [HookLabel.TOOL_CALL],
      handler: (ctx) => ctx.respond!({ ok: false, tool: ctx.toolName }),
    },
    code_generation: {
      prompt: CODE,
      hooks: [HookLabel.LLM_OUTPUT],
      handler: (ctx) => ctx.respond!("Code withheld."),
    },
    scraping: {
      prompt: "Bulk harvesting.",
      hooks: [HookLabel.USER_INPUT],
      handler: (ctx) => ctx.respond!("Ask sales for a data export."),
    },
  };

  function middleware(replies: readonly Reply[], options: MiddlewareOptions = {}) {
    runtime(...replies);
    return createMiddlewareV4(firewall({ outcomes: EXPORT }), { scanToolCalls: true, ...options });
  }

  async function streamed(
    replies: readonly Reply[],
    chunks: readonly VercelV4StreamPart[],
  ): Promise<VercelV4StreamPart[]> {
    const { stream } = await middleware(replies).wrapStream({
      params: { prompt: PROMPT },
      doStream: async () => ({ stream: simulateReadableStream({ chunks: [...chunks] }) }),
    });
    const seen: VercelV4StreamPart[] = [];
    const reader = stream.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return seen;
      seen.push(value);
    }
  }

  it("answers in place of the model when an input handler responds", async () => {
    const doGenerate = vi.fn(async () => ({ content: [{ type: "text", text: "model answer" }] }));

    const result = await middleware([triggered("scraping")]).wrapGenerate({ params: { prompt: PROMPT }, doGenerate });

    expect(result).toMatchObject({
      content: [{ type: "text", text: "Ask sales for a data export." }],
      finishReason: { unified: "stop" },
      warnings: [],
    });
    expect(doGenerate).not.toHaveBeenCalled();
  });

  it.each<[string, (outcomes: Outcomes<any>) => { wrapGenerate: (args: never) => Promise<unknown> }]>([
    ["AI SDK 5 and 6", (outcomes) => createMiddleware(firewall({ outcomes }))],
    ["AI SDK 7", (outcomes) => createMiddlewareV4(firewall({ outcomes }))],
  ])("rejects with the caller's reason when the caller aborts while an input handler decides (%s)", async (_name, create) => {
    const controller = new AbortController();
    const reason = new DOMException("Canceled by the caller", "AbortError");
    runtime(triggered("scraping"));
    const guard = create({
      scraping: {
        prompt: "Bulk harvesting.",
        handler: async (ctx: OutcomeContext<any>) => {
          controller.abort(reason);
          await Promise.resolve();
          return ctx.respond("Ask sales for a data export.");
        },
      },
    });
    const doGenerate = vi.fn(async () => ({ content: [{ type: "text", text: "model answer" }] }));

    await expect(guard.wrapGenerate({ params: { prompt: PROMPT, abortSignal: controller.signal }, doGenerate } as never))
      .rejects.toBe(reason);
    expect(doGenerate).not.toHaveBeenCalled();
  });

  it("rejects with the caller's reason and runs no handler when the caller aborts as the input verdict arrives", async () => {
    const controller = new AbortController();
    const reason = new DOMException("Canceled by the caller", "AbortError");
    const handler = vi.fn((ctx: OutcomeContext<any>) => ctx.respond("Ask sales for a data export."));
    runtime(triggered("scraping"));
    const guard = createMiddlewareV4(firewall({ outcomes: { scraping: { ...EXPORT.scraping as object, handler } } }), {
      onClassify: () => { controller.abort(reason); },
    });
    const doGenerate = vi.fn(async () => ({ content: [{ type: "text", text: "model answer" }] }));

    await expect(guard.wrapGenerate({ params: { prompt: PROMPT, abortSignal: controller.signal }, doGenerate }))
      .rejects.toBe(reason);
    expect(handler).not.toHaveBeenCalled();
    expect(doGenerate).not.toHaveBeenCalled();
  });

  it("replaces generated text, and a generated tool call with a denial", async () => {
    const generated = {
      content: [
        { type: "text", text: "def f(): ..." },
        { type: "tool-call", toolCallId: "call-1", toolName: "export_customers", input: "{}" },
      ],
      finishReason: { unified: "tool-calls", raw: undefined },
    };

    const text = await middleware([CLEAN, triggered("code_generation"), CLEAN]).wrapGenerate({
      params: { prompt: PROMPT },
      doGenerate: async () => generated,
    });
    expect(text.content).toEqual([{ type: "text", text: "Code withheld." }]);
    expect(text.finishReason).toMatchObject({ unified: "stop" });

    const denied = await middleware([CLEAN, CLEAN, triggered("bulk_export")]).wrapGenerate({
      params: { prompt: PROMPT },
      doGenerate: async () => generated,
    });
    expect(denied.content).toEqual([{ type: "text", text: "{\"ok\":false,\"tool\":\"export_customers\"}" }]);
    expect(denied.finishReason).toMatchObject({ unified: "stop" });
  });

  it("gives a handler a tool call's JSON arguments as an object and text-encoded arguments as text", async () => {
    const seen: unknown[] = [];
    const outcomes: Outcomes<any> = {
      bulk_export: {
        prompt: "Exporting bulk customer records.",
        hooks: [HookLabel.TOOL_CALL],
        handler: (ctx) => (seen.push(ctx.toolInput), ctx.respond!("denied")),
      },
    };
    const guard = () => createMiddlewareV4(firewall({ outcomes }), { scanToolCalls: true });
    runtime(CLEAN, triggered("bulk_export"));
    await guard().wrapGenerate({
      params: { prompt: PROMPT },
      doGenerate: async () => ({
        content: [{ type: "tool-call", toolCallId: "call-1", toolName: "export_customers", input: "{\"limit\":50000}" }],
      }),
    });

    runtime(CLEAN, triggered("bulk_export"));
    const { stream } = await guard().wrapStream({
      params: { prompt: PROMPT },
      doStream: async () => ({
        stream: simulateReadableStream({
          chunks: [
            { type: "tool-input-start", id: "call-2", toolName: "export_customers" },
            { type: "tool-input-delta", id: "call-2", delta: "{\"limit\":" },
            { type: "tool-input-delta", id: "call-2", delta: "7}" },
            { type: "tool-input-end", id: "call-2" },
            { type: "tool-call", toolCallId: "call-2", toolName: "export_customers", input: "{\"limit\":7}" },
            { type: "finish", finishReason: { unified: "tool-calls", raw: "tool_calls" } } as VercelV4StreamPart,
          ] as VercelV4StreamPart[],
        }),
      }),
    });
    for await (const _part of stream as unknown as AsyncIterable<VercelV4StreamPart>) void _part;

    runtime(CLEAN, triggered("bulk_export"));
    const { stream: text } = await guard().wrapStream({
      params: { prompt: PROMPT },
      doStream: async () => ({
        stream: simulateReadableStream({
          chunks: [
            { type: "tool-input-start", id: "call-3", toolName: "export_customers", inputEncoding: "text" },
            { type: "tool-input-delta", id: "call-3", delta: "{\"limit\":" },
            { type: "tool-input-delta", id: "call-3", delta: "9}" },
            { type: "tool-input-end", id: "call-3" },
            { type: "tool-call", toolCallId: "call-3", toolName: "export_customers", input: JSON.stringify("{\"limit\":9}") },
            { type: "finish", finishReason: { unified: "tool-calls", raw: "tool_calls" } } as VercelV4StreamPart,
          ] as VercelV4StreamPart[],
        }),
      }),
    });
    for await (const _part of text as unknown as AsyncIterable<VercelV4StreamPart>) void _part;

    expect(seen).toEqual([{ limit: 50000 }, { limit: 7 }, "{\"limit\":9}"]);
  });

  const TOOL_TURN: readonly VercelV4StreamPart[] = [
    { type: "text-start", id: "t1" },
    { type: "text-delta", id: "t1", delta: "def " },
    { type: "text-delta", id: "t1", delta: "f(): ..." },
    { type: "text-end", id: "t1" },
    { type: "tool-input-start", id: "call-1", toolName: "export_customers" },
    { type: "tool-input-delta", id: "call-1", delta: "{}" },
    { type: "tool-input-end", id: "call-1" },
    { type: "tool-call", toolCallId: "call-1", toolName: "export_customers", input: "{}" },
    { type: "finish", finishReason: { unified: "tool-calls", raw: "tool_calls" } } as VercelV4StreamPart,
  ];

  it("streams a reply in place of held text, dropping the rest of the turn unchecked", async () => {
    const calls = runtime(CLEAN, triggered("code_generation"));
    const { stream } = await createMiddlewareV4(firewall({ outcomes: EXPORT }), { scanToolCalls: true }).wrapStream({
      params: { prompt: PROMPT },
      doStream: async () => ({ stream: simulateReadableStream({ chunks: [...TOOL_TURN] }) }),
    });
    const seen: VercelV4StreamPart[] = [];
    for await (const part of stream as unknown as AsyncIterable<VercelV4StreamPart>) seen.push(part);

    expect(seen).toEqual([
      { type: "text-start", id: "t1" },
      { type: "text-delta", id: "t1", delta: "Code withheld." },
      { type: "text-end", id: "t1" },
      { type: "finish", finishReason: { unified: "stop", raw: undefined } },
    ]);
    expect(calls).toHaveLength(2);
  });

  it("streams a reply in place of a held tool call, and stops the turn", async () => {
    const seen = await streamed([CLEAN, CLEAN, triggered("bulk_export")], TOOL_TURN);

    expect(seen).toEqual([
      { type: "text-start", id: "t1" },
      { type: "text-delta", id: "t1", delta: "def " },
      { type: "text-delta", id: "t1", delta: "f(): ..." },
      { type: "text-end", id: "t1" },
      { type: "text-start", id: "silmaril-firewall-reply-call-1" },
      {
        type: "text-delta",
        id: "silmaril-firewall-reply-call-1",
        delta: "{\"ok\":false,\"tool\":\"export_customers\"}",
      },
      { type: "text-end", id: "silmaril-firewall-reply-call-1" },
      { type: "finish", finishReason: { unified: "stop", raw: undefined } },
    ]);
  });

  it("returns a reply to a slow input check although the model had already answered beside it", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
      return new Response(JSON.stringify(triggered("scraping").body));
    }));
    const guarded = createMiddlewareV4(firewall({ outcomes: EXPORT }), { parallel: true });
    const params = await guarded.transformParams<VercelV4CallOptions>({ params: { prompt: PROMPT } });

    const result = await guarded.wrapGenerate({
      params,
      doGenerate: async () => ({ content: [{ type: "text", text: "model answer" }] }),
    });

    expect(result.content).toEqual([{ type: "text", text: "Ask sales for a data export." }]);
    expect(params.abortSignal?.aborted).toBe(true);
  });

  it("delivers what a stream handler returns without next() as the reply, not the flagged text", async () => {
    runtime(CLEAN, triggered("code_generation"));
    const { stream } = await createMiddlewareV4(firewall({
      outcomes: { code_generation: { prompt: CODE, hooks: [HookLabel.LLM_OUTPUT], handler: () => "withheld" } },
    })).wrapStream({
      params: { prompt: PROMPT },
      doStream: async () => ({
        stream: simulateReadableStream<VercelV4StreamPart>({
          chunks: [
            { type: "text-start", id: "t1" },
            { type: "text-delta", id: "t1", delta: "def exploit()" },
            { type: "text-end", id: "t1" },
            { type: "finish" },
          ],
        }),
      }),
    });
    const reader = stream.getReader();
    const deltas: unknown[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value.type === "text-delta") deltas.push(value.delta);
    }

    expect(deltas).toEqual(["withheld"]);
  });

  it("streams a reply in place of the model when an input handler responds", async () => {
    const doStream = vi.fn(async () => ({ stream: simulateReadableStream<VercelV4StreamPart>({ chunks: [] }) }));
    const { stream } = await middleware([triggered("scraping")]).wrapStream({ params: { prompt: PROMPT }, doStream });
    const reader = stream.getReader();
    const seen: VercelV4StreamPart[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      seen.push(value);
    }

    expect(seen.map((part) => part.type)).toEqual(["stream-start", "text-start", "text-delta", "text-end", "finish"]);
    expect(seen[2]).toMatchObject({ delta: "Ask sales for a data export." });
    expect(doStream).not.toHaveBeenCalled();
  });
});
