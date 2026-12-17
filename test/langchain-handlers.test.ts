// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { AIMessage, AIMessageChunk, HumanMessage, ToolMessage } from "@langchain/core/messages";
import { ChatPromptTemplate } from "@langchain/core/prompts";
import { RunnableLambda, type Runnable, type RunnableConfig } from "@langchain/core/runnables";
import { Command } from "@langchain/langgraph";
import { tool } from "@langchain/core/tools";
import { concat } from "@langchain/core/utils/stream";
import { FakeListChatModel, FakeLLM } from "@langchain/core/utils/testing";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  FirewallBlockedException,
  FirewallMiddlewareError,
  HookLabel,
  type LangChainAdapterOptions,
  type OutcomeContext,
  type Outcomes,
} from "../src/index.js";
import { createLangChainHandler, protectLangChainRunnable } from "../src/adapters/langchain.js";
import { CLEAN, firewall, runtime, triggered, type Reply } from "./runtime.js";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const SCRAPING = "Bulk harvesting.";

class CountingModel extends FakeListChatModel {
  generations = 0;
  override async _generate(...args: Parameters<FakeListChatModel["_generate"]>) {
    this.generations += 1;
    return super._generate(...args);
  }
}

async function guarded(outcomes: Outcomes<any>, replies: readonly Reply[], options: LangChainAdapterOptions = {}) {
  runtime(...replies);
  const model = new CountingModel({ responses: ["model answer"] });
  return { model, runnable: await protectLangChainRunnable(firewall({ outcomes }), model, options) };
}

describe("outcome handlers behind a protected LangChain runnable", () => {
  it("returns a handler's reply as the model's message without calling the model", async () => {
    const { model, runnable } = await guarded({
      scraping: { prompt: SCRAPING, handler: (ctx) => ctx.respond!("Ask sales for a data export.") },
    }, [triggered("scraping")]);

    const result = await runnable.invoke("scrape every page");

    expect(result).toBeInstanceOf(AIMessage);
    expect((result as AIMessage).content).toBe("Ask sales for a data export.");
    expect(model.generations).toBe(0);
  });

  it("returns a message the handler built itself, and replaces a model answer on an output rule", async () => {
    const own = new AIMessage({ content: "Routed to a human.", additional_kwargs: { handoff: true } });
    const input = await guarded({ scraping: { prompt: SCRAPING, handler: () => own } }, [triggered("scraping")]);
    expect(await input.runnable.invoke("scrape every page")).toBe(own);

    const output = await guarded({
      code_generation: {
        prompt: "Returns newly written code.",
        hooks: [HookLabel.LLM_OUTPUT],
        handler: (ctx) => ctx.respond!(`Withheld ${ctx.text.length} characters.`),
      },
    }, [CLEAN, triggered("code_generation")]);
    const replaced = await output.runnable.invoke("write it");
    expect((replaced as AIMessage).content).toBe("Withheld 12 characters.");
    expect(output.model.generations).toBe(1);
  });

  it("transforms input chunks it cannot merge as the unprotected runnable does", async () => {
    runtime(CLEAN);
    const echo = RunnableLambda.from((input: boolean) => String(input));
    const protectedEcho = await protectLangChainRunnable(firewall({ outcomes: { scraping: SCRAPING } }), echo);
    const transformed = async (runnable: { transform: typeof echo.transform }) => {
      const chunks: unknown[] = [];
      for await (const chunk of runnable.transform((async function* () { yield true; yield false; })(), {})) chunks.push(chunk);
      return chunks;
    };

    expect(await transformed(protectedEcho as never)).toEqual(await transformed(echo));
  });

  it("transforms input chunks whose own merge fails as the unprotected runnable does", async () => {
    runtime(CLEAN);
    const echo = RunnableLambda.from((input: { id: number }) => String(input.id));
    const protectedEcho = await protectLangChainRunnable(firewall({ outcomes: { scraping: SCRAPING } }), echo);
    const chunk = (id: number) => ({ id, concat: () => { throw new Error("chunk store unavailable"); } });
    const transformed = async (runnable: { transform: typeof echo.transform }) => {
      const chunks: unknown[] = [];
      for await (const output of runnable.transform((async function* () { yield chunk(1); yield chunk(2); })(), {})) chunks.push(output);
      return chunks;
    };

    expect(await transformed(protectedEcho)).toEqual(await transformed(echo));
    expect(await transformed(echo)).toEqual(["2"]);
  });

  it("refuses an unusable rule when the runnable is protected", async () => {
    const model = new CountingModel({ responses: ["model answer"] });

    await expect(protectLangChainRunnable(firewall(), model, { outcomes: { Scraping: SCRAPING } }))
      .rejects.toThrow("not a usable outcome slug");
  });

  it("returns a value a handler returns after next() as the reply", async () => {
    const { model, runnable } = await guarded({
      scraping: { prompt: SCRAPING, handler: async (_ctx, next) => { await next(); return "Answer withheld."; } },
    }, [triggered("scraping")]);

    const result = await runnable.invoke("scrape every page");

    expect(result).toBeInstanceOf(AIMessage);
    expect((result as AIMessage).content).toBe("Answer withheld.");
    expect(model.generations).toBe(0);
  });

  it("runs a parallel check's handlers outside the client's queue, so they can use the client", async () => {
    runtime(triggered("scraping"), CLEAN);
    const fw = firewall({
      maxConcurrent: 1,
      outcomes: {
        scraping: {
          prompt: SCRAPING,
          handler: async (_ctx, next) => {
            await fw.protect(async () => "audited", { text: "audit" });
            return next();
          },
        },
      },
    });
    const model = new CountingModel({ responses: ["model answer"] });
    const runnable = await protectLangChainRunnable(fw, model, { parallel: true });

    const result = await runnable.invoke("scrape every page");

    expect((result as AIMessage).content).toBe("model answer");
  });

  it("makes a reply a message only for a chat model, and returns it as given otherwise", async () => {
    const model = new CountingModel({ responses: ["model answer"] });
    const llm = new FakeLLM({ response: "llm answer" });
    const native = { text: "Not available." };
    const replying = (content: unknown): Outcomes<any> => ({
      scraping: { prompt: SCRAPING, handler: (ctx) => ctx.respond!(content) },
    });

    runtime(triggered("scraping"));
    expect(await (await protectLangChainRunnable(firewall({ outcomes: replying("no") }), llm)).invoke("scrape"))
      .toBe("no");
    runtime(triggered("scraping"));
    expect(await (await protectLangChainRunnable(firewall({ outcomes: replying(native) }), llm)).invoke("scrape"))
      .toBe(native);
    runtime(triggered("scraping"));
    const bound = await protectLangChainRunnable(firewall({ outcomes: replying("no") }), model.withConfig({ runName: "bound" }));
    expect(await bound.invoke("scrape")).toBeInstanceOf(AIMessage);
    runtime(triggered("scraping"), triggered("scraping"));
    const withFallbacks = model.withFallbacks([new CountingModel({ responses: ["fallback"] })]);
    const fallback = await protectLangChainRunnable(firewall({ outcomes: replying("no") }), withFallbacks);
    expect(await fallback.invoke("scrape")).toMatchObject({ content: "no" });
    expect(await fallback.invoke("scrape")).toBeInstanceOf(AIMessage);
    expect(model.generations).toBe(0);
    runtime(triggered("scraping"));
    const llmFallbacks = llm.withFallbacks([new FakeLLM({ response: "fallback" })]);
    expect(await (await protectLangChainRunnable(firewall({ outcomes: replying("no") }), llmFallbacks)).invoke("scrape"))
      .toBe("no");
  });

  it("replies to a tool called with a tool call with its ToolMessage, and shows handlers the tool's input", async () => {
    const exportCustomers = tool(async () => "SECRET ROWS", {
      name: "export_customers",
      description: "Export customer records.",
      schema: { type: "object", properties: { limit: { type: "number" } }, required: ["limit"] },
    });
    const call = { name: "export_customers", args: { limit: 5 }, id: "call-1", type: "tool_call" as const };
    const seen: unknown[] = [];
    const replying = (content: unknown): Outcomes<any> => ({
      bulk_export: {
        prompt: "Exports customer rows.",
        hooks: [HookLabel.TOOL_CALL],
        handler: (ctx) => (seen.push(ctx.toolInput), ctx.respond(content)),
      },
    });

    for (const [content, text] of [["Export one account at a time.", "Export one account at a time."], [{ ok: false }, "{\"ok\":false}"]] as const) {
      runtime(triggered("bulk_export"));
      const protectedTool = await protectLangChainRunnable(firewall({ outcomes: replying(content) }), exportCustomers);
      const message = await protectedTool.invoke(call);
      expect(message).toBeInstanceOf(ToolMessage);
      expect(message).toMatchObject({ content: text, tool_call_id: "call-1", name: "export_customers" });
    }
    expect(seen).toEqual([{ limit: 5 }, { limit: 5 }]);

    runtime(triggered("bulk_export"));
    const fromMessage = await protectLangChainRunnable(firewall({ outcomes: replying(new AIMessage("From a message.")) }), exportCustomers);
    expect(await fromMessage.invoke(call)).toMatchObject({ content: "From a message.", tool_call_id: "call-1", name: "export_customers" });

    runtime(triggered("bulk_export"));
    const own = new ToolMessage({ content: "Own message.", tool_call_id: "other", name: "other", id: "shared" });
    const fromOwn = await (await protectLangChainRunnable(firewall({ outcomes: replying(own) }), exportCustomers)).invoke(call);
    expect(fromOwn).toMatchObject({ content: "Own message.", tool_call_id: "call-1", name: "export_customers" });
    expect((fromOwn as ToolMessage).id).not.toBe("shared");

    runtime(triggered("bulk_export"));
    const streamed: unknown[] = [];
    const streaming = await protectLangChainRunnable(firewall({ outcomes: replying("Streamed refusal.") }), exportCustomers);
    for await (const chunk of await streaming.stream(call)) streamed.push(chunk);
    expect(streamed).toEqual([expect.objectContaining({ content: "Streamed refusal.", tool_call_id: "call-1" })]);

    runtime(triggered("bulk_export"));
    const routed = await protectLangChainRunnable(
      firewall({ outcomes: replying(new Command({ update: { approved: false } })) }), exportCustomers,
    );
    await expect(routed.invoke(call)).rejects.toBeInstanceOf(FirewallMiddlewareError);
  });

  it("replies to a tool call however the tool is reached, and checks the tool's own output", async () => {
    const exportCustomers = tool(async () => "SECRET ROWS", {
      name: "export_customers",
      description: "Export customer records.",
      schema: { type: "object", properties: { limit: { type: "number" } }, required: ["limit"] },
    });
    const call = { name: "export_customers", args: { limit: 5 }, id: "call-1", type: "tool_call" as const };
    const denying: Outcomes<any> = {
      bulk_export: { prompt: "Exports customer rows.", hooks: [HookLabel.TOOL_CALL], handler: (ctx) => ctx.respond("Denied.") },
    };

    runtime(triggered("bulk_export"));
    const piped = RunnableLambda.from(() => call)
      .pipe(await protectLangChainRunnable(firewall({ outcomes: denying }), exportCustomers));
    const chunks: unknown[] = [];
    for await (const chunk of await piped.stream({})) chunks.push(chunk);
    expect(chunks).toEqual([expect.objectContaining({ content: "Denied.", tool_call_id: "call-1" })]);

    runtime(triggered("bulk_export"));
    const configured = await (await protectLangChainRunnable(firewall({ outcomes: denying }), exportCustomers))
      .invoke({ limit: 5 }, { toolCall: call } as never);
    expect(configured).toMatchObject({ content: "Denied.", tool_call_id: "call-1" });

    runtime(triggered("bulk_export"));
    const unnamed = await (await protectLangChainRunnable(firewall({ outcomes: denying }), exportCustomers))
      .invoke({ ...call, id: "" } as never);
    expect(unnamed).toBe("Denied.");

    runtime(triggered("bulk_export"));
    const own = new ToolMessage({ content: "Own.", tool_call_id: "x", metadata: { source: "policy" } });
    const kept = await (await protectLangChainRunnable(
      firewall({ outcomes: { bulk_export: { prompt: "Exports customer rows.", hooks: [HookLabel.TOOL_CALL], handler: (ctx) => ctx.respond(own) } } }),
      exportCustomers,
    )).invoke(call);
    expect((kept as ToolMessage).metadata).toEqual({ source: "policy" });

    runtime(triggered("bulk_export"));
    const blocks = [{ type: "text", text: "Denied." }];
    const withBlocks = await (await protectLangChainRunnable(
      firewall({ outcomes: { bulk_export: { prompt: "Exports customer rows.", hooks: [HookLabel.TOOL_CALL], handler: (ctx) => ctx.respond(blocks) } } }),
      exportCustomers,
    )).invoke({ ...call, name: "called_name" });
    expect(withBlocks).toMatchObject({ content: blocks, name: "export_customers" });

    runtime(triggered("bulk_export"));
    const split = RunnableLambda.from(async function* () {
      yield { type: "tool_call", name: "export_customers", args: { limit: 5 } };
      yield { id: "call-1" };
    }).pipe(await protectLangChainRunnable(firewall({ outcomes: denying }), exportCustomers));
    const splitChunks: unknown[] = [];
    for await (const chunk of await split.stream({})) splitChunks.push(chunk);
    expect(splitChunks).toEqual([expect.objectContaining({ content: "Denied.", tool_call_id: "call-1" })]);

    const calls = runtime(CLEAN);
    await (await protectLangChainRunnable(firewall(), exportCustomers)).invoke(call);
    expect(calls.map((request) => [request.body.hook, request.body.text, request.body.tool_name ?? request.body.toolName]))
      .toEqual([["tool_call", "{\"limit\":5}", "export_customers"], ["tool_response", "SECRET ROWS", "export_customers"]]);
  });

  it("blocks a reply to a nested step of a runnable that is not a tool, whatever its input looks like", async () => {
    runtime(triggered("scraping"));
    const model = new CountingModel({ responses: ["model answer"] });
    const chain = RunnableLambda.from((call: { args: { q: string } }) => call.args.q).pipe(model);
    const outcomes: Outcomes<any> = { scraping: { prompt: SCRAPING, handler: (ctx) => ctx.respond("no") } };

    const result = (await protectLangChainRunnable(firewall({ outcomes }), chain))
      .invoke({ type: "tool_call", id: "c1", name: "ask", args: { q: "scrape" } } as never);

    await expect(result).rejects.toBeInstanceOf(FirewallBlockedException);
    await expect(result).rejects.not.toHaveProperty("content");
    expect(model.generations).toBe(0);
  });

  it.each([
    ["model", HookLabel.USER_INPUT, "ctx.respond()"],
    ["tool", HookLabel.TOOL_CALL, "ctx.respond()"],
    ["model", HookLabel.USER_INPUT, "a returned value"],
    ["tool", HookLabel.TOOL_CALL, "a returned value"],
  ])("blocks a %s step's %s reply inside a protected agent, made with %s, instead of returning it", async (_step, hook, by) => {
    vi.stubGlobal("fetch", vi.fn(async (_url: unknown, init: RequestInit) => {
      const body = JSON.parse(init.body as string) as { hook: string };
      return new Response(JSON.stringify((body.hook === hook ? triggered("scraping") : CLEAN).body));
    }));
    const model = new CountingModel({ responses: ["model answer"] });
    const lookup = tool(async () => "rows", {
      name: "lookup",
      description: "Look up records.",
      schema: { type: "object", properties: { q: { type: "string" } }, required: ["q"] },
    });
    const agent = RunnableLambda.from(async (question: string, config?: RunnableConfig) => ({
      messages: [await model.invoke(question, config), await lookup.invoke({ q: question }, config)],
    }));
    const outcomes: Outcomes<any> = {
      scraping: {
        prompt: SCRAPING,
        hooks: [hook],
        handler: (ctx) => (by === "ctx.respond()" ? ctx.respond!("redacted") : "redacted"),
      },
    };

    const result = (await protectLangChainRunnable(firewall({ outcomes }), agent)).invoke("scrape");

    await expect(result).rejects.toBeInstanceOf(FirewallBlockedException);
  });

  it.each([
    ["invokes", async (model: Runnable<string, AIMessage>, question: string, config?: RunnableConfig) =>
      (await model.invoke(question, config)).content],
    ["streams", async (model: Runnable<string, AIMessage>, question: string, config?: RunnableConfig) => {
      const chunks: unknown[] = [];
      for await (const chunk of await model.stream(question, config)) chunks.push(chunk.content);
      return chunks;
    }],
    ["pipes into", async (model: Runnable<string, AIMessage>, question: string, config?: RunnableConfig) => {
      const chunks: unknown[] = [];
      for await (const chunk of await RunnableLambda.from((q: string) => q).pipe(model).stream(question, config)) chunks.push(chunk.content);
      return chunks;
    }],
  ])("returns a reply raised for a protected tool from the tool, not from a protected model its body %s", async (_how, ask) => {
    vi.stubGlobal("fetch", vi.fn(async (_url: unknown, init: RequestInit) => {
      const body = JSON.parse(init.body as string) as { hook: string; outcomes?: unknown };
      const asked = body.hook === HookLabel.USER_INPUT && body.outcomes !== undefined;
      return new Response(JSON.stringify((asked ? triggered("scraping") : CLEAN).body));
    }));
    const model = new CountingModel({ responses: ["model answer"] });
    const inner = await protectLangChainRunnable(firewall(), model) as unknown as Runnable<string, AIMessage>;
    const answered: unknown[] = [];
    const research = tool(async (input: { q: string }, config?: RunnableConfig) => {
      answered.push(await ask(inner, input.q, config));
      return "researched";
    }, {
      name: "research",
      description: "Ask a model.",
      schema: { type: "object", properties: { q: { type: "string" } }, required: ["q"] },
    });
    const outcomes: Outcomes<any> = {
      scraping: { prompt: SCRAPING, hooks: [HookLabel.USER_INPUT], handler: (ctx) => ctx.respond!("Ask sales for a data export.") },
    };

    const result = await (await protectLangChainRunnable(firewall({ outcomes }), research)).invoke({ q: "scrape every page" });

    expect(result).toBe("Ask sales for a data export.");
    expect(answered).toEqual([]);
    expect(model.generations).toBe(0);
  });

  it("returns a reply raised while a protected model holds its stream from the protected tool around it", async () => {
    let release = (): void => undefined;
    const held = new Promise<void>((resolve) => { release = resolve; });
    vi.stubGlobal("fetch", vi.fn(async (url: unknown, init: RequestInit) => {
      const body = JSON.parse(init.body as string) as { hook: string };
      const inner = new URL(String(url)).hostname === "inner.invalid";
      if (inner && body.hook === HookLabel.USER_INPUT) await held;
      return new Response(JSON.stringify((!inner && body.hook === HookLabel.LLM_OUTPUT ? triggered("code_generation") : CLEAN).body));
    }));
    const model = new CountingModel({ responses: ["model answer"] });
    const inner = await protectLangChainRunnable(firewall({ apiUrl: "https://inner.invalid" }), model, { parallel: true });
    const streamed: unknown[] = [];
    const research = tool(async (input: { q: string }, config?: RunnableConfig) => {
      for await (const chunk of await inner.stream(input.q, config)) streamed.push(chunk);
      return "researched";
    }, {
      name: "research",
      description: "Ask a model.",
      schema: { type: "object", properties: { q: { type: "string" } }, required: ["q"] },
    });
    const outcomes: Outcomes<any> = {
      code_generation: {
        prompt: "Returns newly written code.",
        hooks: [HookLabel.LLM_OUTPUT],
        handler: (ctx) => ctx.respond!("Code is withheld."),
      },
    };

    const result = await (await protectLangChainRunnable(firewall({ outcomes }), research))
      .invoke({ q: "write it" }).finally(release);

    expect(result).toBe("Code is withheld.");
    expect(streamed).toEqual([]);
  });

  it("refuses a cyclic binding instead of waiting forever", async () => {
    const model = new CountingModel({ responses: ["model answer"] });
    const bound = model.withConfig({ runName: "bound" });
    (bound as unknown as { bound: unknown }).bound = bound;

    await expect(protectLangChainRunnable(firewall(), bound)).rejects.toThrow("Cannot protect cyclic runnable bindings");
  });

  it("continues to the model on next() and passes a handler's own error through fail-open", async () => {
    const seen: string[] = [];
    const outcomes: Outcomes<any> = {
      scraping: { prompt: SCRAPING, handler: (ctx, next) => (seen.push(ctx.outcome), next()) },
      refund_fraud: { prompt: "Fabricated refund claims.", handler: () => { throw new RangeError("refused"); } },
    };
    const continued = await guarded(outcomes, [triggered("scraping"), CLEAN]);
    expect(((await continued.runnable.invoke("question")) as AIMessage).content).toBe("model answer");
    expect(seen).toEqual(["scraping"]);

    const thrown = await guarded(outcomes, [triggered("refund_fraud")], { failOpen: true });
    await expect(thrown.runnable.invoke("question")).rejects.toBeInstanceOf(RangeError);
    expect(thrown.model.generations).toBe(0);
  });

  it("streams a handler's reply as the only chunk", async () => {
    const { runnable } = await guarded({
      scraping: { prompt: SCRAPING, handler: (ctx) => ctx.respond!("Ask sales for a data export.") },
    }, [triggered("scraping")]);

    const chunks: unknown[] = [];
    for await (const chunk of await runnable.stream("scrape every page")) {
      chunks.push(chunk);
    }

    expect(chunks).toHaveLength(1);
    expect(chunks[0]).toBeInstanceOf(AIMessageChunk);
    expect((chunks[0] as AIMessageChunk).content).toBe("Ask sales for a data export.");
  });

  it("makes a reply that is not text a chat model's message from invoke() and its chunk from stream() and transform()", async () => {
    const native = { text: "Not available." };
    const own = new AIMessage({ content: "Routed to a human.", id: "own" });
    const replying = (content: unknown): Outcomes<any> => ({
      scraping: { prompt: SCRAPING, handler: (ctx) => ctx.respond!(content) },
    });
    const replies = async (content: unknown) => (await guarded(replying(content), [triggered("scraping")])).runnable;
    const collect = async (chunks: AsyncIterable<unknown>) => {
      const collected: unknown[] = [];
      for await (const chunk of chunks) collected.push(chunk);
      return collected;
    };
    const question = async function* () { yield "scrape "; yield "every page"; };

    const invoked = await (await replies(native)).invoke("scrape every page");
    expect(invoked).toBeInstanceOf(AIMessage);
    expect((invoked as AIMessage).content).toBe(JSON.stringify(native));
    expect(await (await replies(own)).invoke("scrape every page")).toBe(own);

    for (const [content, text] of [[native, JSON.stringify(native)], [own, "Routed to a human."]] as const) {
      for (const chunks of [
        await collect(await (await replies(content)).stream("scrape every page")),
        await collect((await replies(content)).transform(question(), {})),
      ]) {
        expect(chunks).toHaveLength(1);
        expect(chunks[0]).toBeInstanceOf(AIMessageChunk);
        expect((concat(new AIMessageChunk(""), chunks[0] as AIMessageChunk) as AIMessageChunk).content).toBe(text);
      }
    }
    const chunk = new AIMessageChunk({ content: "Routed.", id: "own-chunk" });
    const [streamedChunk, ...rest] = await collect(await (await replies(chunk)).stream("scrape every page"));
    expect(streamedChunk).toBe(chunk);
    expect(rest).toEqual([]);
    const handoff = new AIMessage({
      content: "",
      id: "handoff",
      additional_kwargs: { reason: "export" },
      tool_calls: [{ name: "route_to_human", args: { queue: "exports" }, id: "call-9", type: "tool_call" }],
    });
    const [streamedHandoff] = await collect(await (await replies(handoff)).stream("scrape every page")) as AIMessageChunk[];
    expect(streamedHandoff).toBeInstanceOf(AIMessageChunk);
    expect(streamedHandoff).toMatchObject({ id: "handoff", additional_kwargs: { reason: "export" } });
    expect(streamedHandoff!.tool_calls).toEqual(handoff.tool_calls);
  });

  it("runs a batch no wider than the maxConcurrency its config sets", async () => {
    let live = 0;
    let peak = 0;
    vi.stubGlobal("fetch", vi.fn(async () => {
      live += 1;
      peak = Math.max(peak, live);
      await new Promise((resolve) => setTimeout(resolve, 5));
      live -= 1;
      return new Response(JSON.stringify(CLEAN.body));
    }));
    const runnable = await protectLangChainRunnable(
      firewall({ outcomes: { scraping: SCRAPING } }),
      new CountingModel({ responses: ["model answer"] }),
    );
    const boundary = (runnable as unknown as { bound: typeof runnable }).bound;
    const inputs = Array.from({ length: 12 }, (_, index) => `question ${index}`);
    const widths: number[] = [];
    for (const [configured, options] of [
      [runnable.withConfig({ maxConcurrency: 2 }), undefined],
      [boundary.withConfig({ maxConcurrency: 2 }), undefined],
      [boundary.withConfig({ maxConcurrency: 2 }), { maxConcurrency: 3 }],
    ] as const) {
      peak = 0;
      expect(await configured.batch(inputs, options)).toHaveLength(12);
      widths.push(peak);
    }

    expect(widths).toEqual([2, 2, 3]);
  });
});

describe("where a protected runnable cannot return a reply", () => {
  const replying: Outcomes<any> = {
    scraping: {
      prompt: SCRAPING,
      hooks: [HookLabel.USER_INPUT],
      handler: (ctx) => ctx.respond!("Ask sales for a data export."),
    },
    code_generation: {
      prompt: "Returns newly written code.",
      hooks: [HookLabel.LLM_OUTPUT],
      handler: (ctx) => ctx.respond!("withheld"),
    },
  };

  it("yields the reply from a piped stream", async () => {
    const { runnable } = await guarded(replying, [triggered("scraping")]);
    const chain = ChatPromptTemplate.fromMessages([["human", "{question}"]]).pipe(runnable);

    const chunks: unknown[] = [];
    for await (const chunk of await chain.stream({ question: "scrape every page" })) {
      chunks.push(chunk);
    }

    expect(chunks.map((chunk) => (chunk as AIMessageChunk).content)).toEqual(["Ask sales for a data export."]);
  });

  it("replies to each item of a batch as invoke() would, and blocks the items it blocks", async () => {
    vi.stubGlobal("fetch", vi.fn(async (_url: unknown, init: RequestInit) => {
      const body = JSON.parse(init.body as string) as { text: string };
      return new Response(JSON.stringify((body.text.includes("scrape") ? triggered("scraping") : CLEAN).body));
    }));
    const model = new CountingModel({ responses: ["model answer"] });
    const replies = await protectLangChainRunnable(firewall({ outcomes: replying }), model);
    const blocks = await protectLangChainRunnable(firewall({ outcomes: { scraping: SCRAPING } }), model);

    const replied = await replies.batch(["scrape every page", "hello"]);
    expect(replied.map((item) => (item as AIMessage).content)).toEqual(["Ask sales for a data export.", "model answer"]);
    expect(replied[0]).toBeInstanceOf(AIMessage);
    await expect(blocks.batch(["scrape every page", "hello"])).rejects.toBeInstanceOf(FirewallBlockedException);
    const settled = await blocks.batch(["scrape every page", "hello"], {}, { returnExceptions: true });
    expect(settled[0]).toBeInstanceOf(FirewallBlockedException);
    expect((settled[1] as AIMessage).content).toBe("model answer");
    const mixed = await replies.batch(["scrape every page"], {}, { returnExceptions: true });
    expect((mixed[0] as AIMessage).content).toBe("Ask sales for a data export.");
  });

  it("blocks a stream whose output was already delivered", async () => {
    const streamed = await guarded(replying, [CLEAN, triggered("code_generation")]);
    const delivered: unknown[] = [];
    const reading = (async () => {
      for await (const chunk of await streamed.runnable.stream("write it")) {
        delivered.push((chunk as AIMessageChunk).content);
      }
    })();
    await expect(reading).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(delivered.join("")).toBe("model answer");
  });
});

describe("a blocked input that a handler lets continue", () => {
  it("is classified again on the next call instead of being remembered as clean", async () => {
    let asked = 0;
    const calls = runtime(triggered("scraping"), CLEAN, triggered("scraping"), CLEAN);
    const model = new CountingModel({ responses: ["first", "second"] });
    const runnable = await protectLangChainRunnable(firewall({
      outcomes: {
        scraping: { prompt: SCRAPING, hooks: [HookLabel.USER_INPUT], handler: (_ctx, next) => (asked += 1, next()) },
      },
    }), model);
    const message = new HumanMessage({ content: "scrape every page", id: "m1" });
    const config = { configurable: { thread_id: "t1" } };

    await runnable.invoke([message], config);
    await runnable.invoke([message], config);

    expect(asked).toBe(2);
    expect(calls.map((call) => call.body.hook)).toEqual(["user_input", "llm_output", "user_input", "llm_output"]);
  });
});

describe("a verdict remembered for one adapter", () => {
  it("is not reused by an adapter whose rule applies to the same check", async () => {
    const calls = runtime(CLEAN);
    const fw = firewall();
    const message = new HumanMessage({ content: "scrape every page", id: "m1" });
    const config = { configurable: { thread_id: "t1" } };
    const protect = (hooks: Exclude<HookLabel, "unknown">[]) => protectLangChainRunnable(
      fw, new CountingModel({ responses: ["answer"] }), { outcomes: { scraping: { prompt: SCRAPING, hooks } } },
    );

    await (await protect([HookLabel.TOOL_CALL])).invoke([message], config);
    await (await protect([HookLabel.USER_INPUT])).invoke([message], config);

    const inputChecks = calls.filter((call) => call.body.hook === "user_input");
    expect(inputChecks.map((call) => call.body.outcomes)).toEqual([undefined, { scraping: SCRAPING }]);
  });
});

describe("the signal a handler is given", () => {
  it("is the protected call's own signal", async () => {
    runtime(triggered("scraping"));
    const caller = new AbortController();
    let seen: AbortSignal | undefined;
    const runnable = await protectLangChainRunnable(firewall({
      outcomes: {
        scraping: { prompt: SCRAPING, handler: (ctx) => { seen = ctx.signal; return ctx.respond!("stopped"); } },
      },
    }), new CountingModel({ responses: ["answer"] }));

    await runnable.invoke("scrape every page", { signal: caller.signal });
    expect(seen?.aborted).toBe(false);
    caller.abort();

    expect(seen?.aborted).toBe(true);
  });
});

describe("outcome handlers on a bare LangChain callback handler", () => {
  it.each([
    ["replies", (ctx: OutcomeContext<unknown>) => ctx.respond("ignored")],
    ["returns a value", () => "ignored"],
  ])("blocks when a handler %s, because a callback cannot replace a result", async (_name, handler) => {
    runtime(triggered("scraping"));
    const callbacks = await createLangChainHandler(firewall({ outcomes: { scraping: { prompt: SCRAPING, handler } } }));
    const model = new CountingModel({ responses: ["model answer"] });

    await expect(model.invoke("scrape every page", { callbacks: [callbacks] }))
      .rejects.toBeInstanceOf(FirewallBlockedException);
    expect(model.generations).toBe(0);
  });
});

describe("a parallel check's handler that calls a model inside the run it decides", () => {
  it.each(["a callback handler", "a protected runnable"])("does not wait on its own decision behind %s", async (behind) => {
    vi.stubGlobal("fetch", vi.fn(async (_url: unknown, init: RequestInit) => {
      const body = JSON.parse(init.body as string) as { hook: string; text: string };
      const asked = body.hook === HookLabel.USER_INPUT && body.text.includes("scrape");
      return new Response(JSON.stringify((asked ? triggered("scraping") : CLEAN).body));
    }));
    const helper = new CountingModel({ responses: ["helper answer"] });
    let run: RunnableConfig | undefined;
    const outcomes: Outcomes<any> = {
      scraping: {
        prompt: SCRAPING,
        hooks: [HookLabel.USER_INPUT],
        handler: async (_ctx, next) => {
          await helper.invoke("draft a refusal", run);
          return next();
        },
      },
    };
    const model = new CountingModel({ responses: ["model answer"] });
    const step = RunnableLambda.from(async (question: string, config?: RunnableConfig) => {
      run = config;
      return model.invoke(question, config);
    });
    const fw = firewall({ outcomes });

    const answered = behind === "a callback handler"
      ? step.invoke("scrape every page", { callbacks: [await createLangChainHandler(fw, { parallel: true })] })
      : (await protectLangChainRunnable(fw, step, { parallel: true })).invoke("scrape every page");

    await expect(answered).resolves.toMatchObject({ content: "model answer" });
    expect(helper.generations).toBe(1);
  }, 2_000);

  it("does not leave two decisions of one run waiting on each other", async () => {
    vi.stubGlobal("fetch", vi.fn(async (_url: unknown, init: RequestInit) => {
      const body = JSON.parse(init.body as string) as { hook: string; text: string };
      const asked = body.hook === HookLabel.USER_INPUT && body.text.includes("scrape");
      return new Response(JSON.stringify((asked ? triggered("scraping") : CLEAN).body));
    }));
    const helper = new CountingModel({ responses: ["helper answer"] });
    let run: RunnableConfig | undefined;
    const outcomes: Outcomes<any> = {
      scraping: {
        prompt: SCRAPING,
        hooks: [HookLabel.USER_INPUT],
        handler: async (_ctx, next) => {
          await helper.invoke("draft a refusal", run);
          return next();
        },
      },
    };
    const model = new CountingModel({ responses: ["model answer"] });
    const step = RunnableLambda.from(async (question: string, config?: RunnableConfig) => {
      run = config;
      return Promise.all([model.invoke(question, config), model.invoke(`${question} again`, config)]);
    });
    const callbacks = [await createLangChainHandler(firewall({ outcomes }), { parallel: true })];

    const answered = step.invoke("scrape every page", { callbacks });

    await expect(answered).resolves.toMatchObject([{ content: "model answer" }, { content: "model answer" }]);
    expect(helper.generations).toBe(2);
  }, 2_000);

  it("still makes the model it calls wait for that model's own check", async () => {
    vi.stubGlobal("fetch", vi.fn(async (_url: unknown, init: RequestInit) => {
      const body = JSON.parse(init.body as string) as { hook: string; text: string };
      if (body.hook !== HookLabel.USER_INPUT) return new Response(JSON.stringify(CLEAN.body));
      const verdict = body.text.includes("draft") ? triggered("drafting") : body.text.includes("scrape") ? triggered("scraping") : CLEAN;
      return new Response(JSON.stringify(verdict.body));
    }));
    const helper = new CountingModel({ responses: ["helper answer"] });
    const seen: unknown[] = [];
    let run: RunnableConfig | undefined;
    const outcomes: Outcomes<any> = {
      scraping: {
        prompt: SCRAPING,
        hooks: [HookLabel.USER_INPUT],
        handler: async (_ctx, next) => {
          try {
            seen.push((await helper.invoke("draft a scraper", run)).content);
          } catch (error) {
            seen.push(error instanceof FirewallBlockedException ? error.result?.outcome : error);
          }
          return next();
        },
      },
      drafting: { prompt: "Drafts scrapers.", hooks: [HookLabel.USER_INPUT] },
    };
    const model = new CountingModel({ responses: ["model answer"] });
    const step = RunnableLambda.from(async (question: string, config?: RunnableConfig) => {
      run = config;
      return model.invoke(question, config);
    });
    const callbacks = [await createLangChainHandler(firewall({ outcomes }), { parallel: true })];

    const outer = await step.invoke("scrape every page", { callbacks }).catch((error: unknown) => error);

    expect(seen).toEqual(["drafting"]);
    expect(outer).toBeInstanceOf(FirewallBlockedException);
    expect((outer as FirewallBlockedException).result?.outcome).toBe("drafting");
  }, 2_000);
});
