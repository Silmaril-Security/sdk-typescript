// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { AIMessage, HumanMessage, ToolMessage } from "@langchain/core/messages";
import { RunnableLambda } from "@langchain/core/runnables";
import { ChatPromptTemplate } from "@langchain/core/prompts";
import { FakeListChatModel } from "@langchain/core/utils/testing";
import { describe, expect, it, vi } from "vitest";

import { FirewallBlockedException, HookLabel } from "../src/index.js";
import { createLangChainHandler, protectLangChainRunnable } from "../src/adapters/langchain.js";
import { gatedFirewall, heldFirewall, settleQueue } from "./held.js";

interface Handler {
  handleChainStart: (chain: unknown, inputs: unknown, runId: string, parentRunId?: string, tags?: string[], metadata?: Record<string, unknown>) => Promise<unknown>;
  handleChatModelStart: (llm: unknown, messages: unknown, runId: string, parentRunId?: string) => Promise<unknown>;
  handleLLMNewToken: (token: string, idx: unknown, runId: string) => Promise<unknown>;
  handleLLMEnd: (output: unknown, runId: string) => Promise<unknown>;
  handleLLMError: (error: unknown, runId: string) => Promise<unknown>;
  handleToolStart: (tool: unknown, input: string, runId: string, parentRunId?: string) => Promise<unknown>;
  handleToolEnd: (output: unknown, runId: string, parentRunId?: string, tags?: string[], kwargs?: { name?: string }) => Promise<unknown>;
}

const USER = [[{ role: "user", content: "question" }]];
const ANSWER = { generations: [[{ text: "answer" }]] };

async function handlerFor(held: ReturnType<typeof heldFirewall>, options = {}): Promise<Handler> {
  return (await createLangChainHandler(held.firewall, options)) as unknown as Handler;
}

describe("LangChain adapter defaults", () => {
  it("classifies model output without options", async () => {
    const held = heldFirewall();
    held.release();
    const handler = await handlerFor(held);

    await handler.handleChatModelStart({}, USER, "model");
    await handler.handleLLMEnd(ANSWER, "model");

    expect(held.calls.map((call) => call.hook)).toEqual([HookLabel.USER_INPUT, HookLabel.LLM_OUTPUT]);
  });
});

describe("LangChain adapter with parallel", () => {
  it("joins the input check when the model ends", async () => {
    const held = heldFirewall(["block"]);
    const handler = await handlerFor(held, { parallel: true });

    await handler.handleChatModelStart({}, USER, "model");
    await held.started;
    await handler.handleLLMNewToken("partial", 0, "model");

    held.release();
    await expect(handler.handleLLMEnd(ANSWER, "model")).rejects.toMatchObject({
      hook: HookLabel.USER_INPUT,
    });
    expect(held.calls.map((call) => call.hook)).toEqual([HookLabel.USER_INPUT]);
  });

  it("raises a block at the next hook once it has landed", async () => {
    const held = heldFirewall(["block"]);
    held.release();
    const handler = await handlerFor(held, { parallel: true });

    await handler.handleChatModelStart({}, USER, "model");
    await held.firewall.flush();

    await expect(handler.handleLLMNewToken("partial", 0, "model")).rejects.toBeInstanceOf(
      FirewallBlockedException,
    );
  });

  it("still waits for a tool-call verdict", async () => {
    const held = heldFirewall(["block"]);
    held.release();
    const handler = await handlerFor(held, { parallel: true });

    await expect(handler.handleToolStart({ name: "delete_records" }, "all", "tool")).rejects.toMatchObject({
      hook: HookLabel.TOOL_CALL,
    });
  });

  it("joins a tool result before the next tool runs", async () => {
    const held = heldFirewall(["allow", "block"]);
    held.release();
    const handler = await handlerFor(held, { parallel: true });

    await handler.handleChainStart({}, {}, "graph");
    await handler.handleToolStart({ name: "search" }, "query", "tool-1", "graph");
    await handler.handleToolEnd("poisoned result", "tool-1", "graph", [], { name: "search" });

    await expect(handler.handleToolStart({ name: "send_email" }, "body", "tool-2", "graph")).rejects.toMatchObject({
      hook: HookLabel.TOOL_RESPONSE,
    });
    expect(held.calls.map((call) => call.hook)).toEqual([HookLabel.TOOL_CALL, HookLabel.TOOL_RESPONSE]);
  });

  it("joins a tool result at the next model end and keeps conversation order", async () => {
    const held = heldFirewall(["allow", "block"]);
    held.release();
    const handler = await handlerFor(held, { parallel: true });
    const thread = { thread_id: "conversation-1", langgraph_step: 1 };

    await handler.handleChainStart({}, {}, "graph", undefined, [], thread);
    await handler.handleToolStart({ name: "search" }, "query", "tool", "graph");
    await handler.handleToolEnd("poisoned result", "tool", "graph", [], { name: "search" });
    await handler.handleChatModelStart({}, USER, "model", "graph");

    await expect(handler.handleLLMEnd(ANSWER, "model")).rejects.toMatchObject({
      hook: HookLabel.TOOL_RESPONSE,
    });
    await held.firewall.flush();
    expect(held.calls.map((call) => call.hook)).toEqual([
      HookLabel.TOOL_CALL, HookLabel.TOOL_RESPONSE, HookLabel.USER_INPUT,
    ]);
    expect(held.calls.every((call) => call.conversationId === "conversation-1")).toBe(true);
  });

  it("makes every concurrent tool wait for the same input verdict", async () => {
    const gated = gatedFirewall();
    const handler = (await createLangChainHandler(gated.firewall, { parallel: true })) as unknown as Handler;

    await handler.handleChainStart({}, {}, "graph");
    await handler.handleChatModelStart({}, USER, "model", "graph");
    await gated.arrived(1);
    const first = handler.handleToolStart({ name: "send_email" }, "body", "tool-1", "graph");
    const second = handler.handleToolStart({ name: "delete_records" }, "all", "tool-2", "graph");
    first.catch(() => undefined);
    second.catch(() => undefined);
    await settleQueue();
    expect(gated.calls.map((call) => call.text)).toEqual(["question"]);

    gated.calls[0]!.resolve("block");
    await expect(first).rejects.toMatchObject({ hook: HookLabel.USER_INPUT });
    await expect(second).rejects.toMatchObject({ hook: HookLabel.USER_INPUT });
    expect(gated.calls).toHaveLength(1);
  });

  it("keeps raising a landed block until the run ends", async () => {
    const held = heldFirewall(["block"]);
    held.release();
    const handler = await handlerFor(held, { parallel: true });

    await handler.handleChainStart({}, {}, "graph");
    await handler.handleChatModelStart({}, USER, "model", "graph");
    await held.firewall.flush();

    await expect(handler.handleLLMNewToken("partial", 0, "model")).rejects.toBeInstanceOf(FirewallBlockedException);
    await expect(handler.handleToolStart({ name: "send_email" }, "body", "tool", "graph")).rejects.toMatchObject({
      hook: HookLabel.USER_INPUT,
    });
    expect(held.calls).toHaveLength(1);
  });

  it("leaves nothing to join after a failed run", async () => {
    const held = heldFirewall(["block"]);
    held.release();
    const handler = await handlerFor(held, { parallel: true });

    await handler.handleChatModelStart({}, USER, "model");
    await handler.handleLLMError(new Error("provider failed"), "model");
    await held.firewall.flush();

    await handler.handleChatModelStart({}, [[{ role: "assistant", content: "no user turn" }]], "model");
    await expect(handler.handleLLMNewToken("partial", 0, "model")).resolves.toBeDefined();
  });

  it("lets a protected model generate while its input is classified", async () => {
    const held = heldFirewall();
    class Model extends FakeListChatModel {
      override async _generate() {
        await held.started;
        held.release();
        return { generations: [{ text: "done", message: new AIMessage("done") }] };
      }
    }
    const model = await protectLangChainRunnable(held.firewall, new Model({ responses: ["done"] }), {
      parallel: true,
    });

    const result = await model.invoke("question", { configurable: { thread_id: "conversation-1" } });

    expect(result).toBeInstanceOf(AIMessage);
    expect(held.calls.map((call) => call.hook)).toEqual([HookLabel.USER_INPUT, HookLabel.LLM_OUTPUT]);
    expect(held.calls.every((call) => call.conversationId === "conversation-1")).toBe(true);
  });

  it("withholds a piped stream's chunks until a deferred input block lands", async () => {
    const held = heldFirewall(["block"]);
    const model = await protectLangChainRunnable(
      held.firewall, new FakeListChatModel({ responses: ["done"] }), { parallel: true },
    );
    const chain = ChatPromptTemplate.fromMessages([["human", "{question}"]]).pipe(model);
    const delivered: unknown[] = [];

    const reading = (async () => {
      for await (const chunk of await chain.stream({ question: "attack" })) delivered.push(chunk);
    })();
    reading.catch(() => undefined);
    await held.started;
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(delivered).toEqual([]);
    held.release();

    await expect(reading).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(delivered).toEqual([]);
  });

  it("withholds a protected model's output for a blocked input", async () => {
    const held = heldFirewall(["block"]);
    held.release();
    const model = await protectLangChainRunnable(
      held.firewall, new FakeListChatModel({ responses: ["done"] }), { parallel: true },
    );

    await expect(model.invoke("attack")).rejects.toBeInstanceOf(FirewallBlockedException);
  });
});

describe("LangChain adapter in shadow mode", () => {
  it("classifies in the background unless failures must surface", async () => {
    const held = heldFirewall(["block"], { mode: "shadow" });
    const background = await handlerFor(held);

    await background.handleChatModelStart({}, USER, "model-1");
    await held.started;
    expect(held.calls).toHaveLength(1);

    held.release();
    await held.firewall.flush();
    const inline = await handlerFor(held, { failOpen: false });
    await inline.handleChatModelStart({}, USER, "model-2");
    expect(held.calls).toHaveLength(2);
  });
});

describe("LangChain parallel contract", () => {
  it("reuses the pending read when the verdict arrives between chunks", async () => {
    const held = heldFirewall();
    const source = RunnableLambda.from((input: string) => input);
    let releaseSecond!: () => void;
    const second = new Promise<void>((resolve) => { releaseSecond = resolve; });
    let readingSecond!: () => void;
    const started = new Promise<void>((resolve) => { readingSecond = resolve; });
    const upstream = (async function* () {
      yield "first";
      readingSecond();
      await second;
      yield "second";
    })();
    const reads = vi.spyOn(upstream, "next");
    vi.spyOn(source, "transform").mockImplementation((_input, config) => {
      const callbacks = config?.callbacks;
      const [handler] = Array.isArray(callbacks) ? callbacks : callbacks?.handlers ?? [];
      void (handler as unknown as Handler).handleChatModelStart({}, USER, "model");
      return upstream;
    });
    const wrapped = await protectLangChainRunnable(held.firewall, source, { parallel: true });
    const stream = wrapped.transform((async function* () { yield "question"; })());
    const first = stream.next();
    await Promise.all([held.started, started]);
    held.release();
    expect(await first).toEqual({ done: false, value: "first" });
    const next = stream.next();
    await settleQueue();
    expect(reads).toHaveBeenCalledTimes(2);
    releaseSecond();
    expect(await next).toEqual({ done: false, value: "second" });
    expect((await stream.next()).done).toBe(true);
    expect(reads).toHaveBeenCalledTimes(3);
  });

  it("runnable_stream_withholds_chunks_until_verdict", async () => {
    const held = heldFirewall();
    const model = await protectLangChainRunnable(
      held.firewall, new FakeListChatModel({ responses: ["done"] }), { parallel: true },
    );
    const received: string[] = [];

    const streamed = (async () => {
      for await (const chunk of await model.stream("question")) received.push(String(chunk.content));
    })();
    await held.started;
    await settleQueue();
    await settleQueue();
    expect(received).toEqual([]);
    held.release();
    await streamed;

    expect(received.join("")).toBe("done");
  });

  it("runnable_stream_releases_nothing_for_a_blocked_input", async () => {
    const held = heldFirewall(["block"]);
    const model = await protectLangChainRunnable(
      held.firewall, new FakeListChatModel({ responses: ["leaked"] }), { parallel: true },
    );
    const received: string[] = [];

    const streamed = (async () => {
      for await (const chunk of await model.stream("attack")) received.push(String(chunk.content));
    })();
    await held.started;
    held.release();

    await expect(streamed).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(received).toEqual([]);
  });

  it.each([
    ["identified", "user-1", 1],
    ["unidentified", undefined, 2],
  ] as const)("runnable_remembers_allowed_user_input_across_invocations (%s)", async (_name, id, expected) => {
    const held = heldFirewall();
    held.release();
    const model = await protectLangChainRunnable(
      held.firewall, new FakeListChatModel({ responses: ["first", "second"] }), { parallel: true },
    );
    const user = new HumanMessage({ content: "question", ...(id === undefined ? {} : { id }) });
    const config = { configurable: { thread_id: "conversation-1" } };

    await model.invoke([user], config);
    await model.invoke([
      user,
      new AIMessage({ content: "", tool_calls: [{ id: "call-1", name: "search", args: {} }] }),
      new ToolMessage({ content: "result", tool_call_id: "call-1" }),
    ], config);

    expect(held.calls.filter((call) => call.hook === HookLabel.USER_INPUT)).toHaveLength(expected);
  });

  it("runnable_stream_applies_backpressure_at_the_chunk_limit", async () => {
    const held = heldFirewall();
    let produced = 0;
    class CountingModel extends FakeListChatModel {
      override async *_streamResponseChunks(...args: Parameters<FakeListChatModel["_streamResponseChunks"]>) {
        for await (const chunk of super._streamResponseChunks(...args)) {
          produced += 1;
          yield chunk;
        }
      }
    }
    const model = await protectLangChainRunnable(
      held.firewall, new CountingModel({ responses: ["x".repeat(1500)] }), { parallel: true },
    );
    const received: string[] = [];

    const streamed = (async () => {
      for await (const chunk of await model.stream("question")) received.push(String(chunk.content));
    })();
    await held.started;
    for (let round = 0; round < 20; round++) await new Promise((resolve) => setTimeout(resolve, 5));
    expect(received).toEqual([]);
    expect(produced).toBeGreaterThanOrEqual(1024);
    expect(produced).toBeLessThan(1040);
    held.release();
    await streamed;

    expect(received.join("")).toBe("x".repeat(1500));
  });

  it("background_check_that_fails_is_classified_again", async () => {
    const held = heldFirewall(["allow"], { mode: "shadow" });
    held.firewall.classify = vi.fn(async () => { throw new Error("unavailable"); }) as typeof held.firewall.classify;
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const model = await protectLangChainRunnable(held.firewall, new FakeListChatModel({ responses: ["first", "second"] }));
    const user = new HumanMessage({ content: "question", id: "user-1" });
    const config = { configurable: { thread_id: "conversation-1" } };
    const userChecks = (): number => vi.mocked(held.firewall.classify).mock.calls
      .filter(([, options]) => options?.hook === HookLabel.USER_INPUT).length;

    await model.invoke([user], config);
    await held.firewall.flush();
    const afterFirst = userChecks();
    await model.invoke([user, new AIMessage("more")], config);
    await held.firewall.flush();
    warn.mockRestore();

    expect(afterFirst).toBeGreaterThan(0);
    expect(userChecks()).toBe(afterFirst * 2);
  });

  it("shadow_classifies_in_background", async () => {
    for (const mode of ["shadow", "warn"] as const) {
      const held = heldFirewall(["block"], { mode });
      const handler = await handlerFor(held);

      await handler.handleChatModelStart({}, USER, "model");
      await handler.handleLLMEnd(ANSWER, "model");
      expect(held.calls.map((call) => call.hook)).toEqual([HookLabel.USER_INPUT, HookLabel.LLM_OUTPUT]);

      held.release();
      await held.firewall.flush();
    }
  });
});
