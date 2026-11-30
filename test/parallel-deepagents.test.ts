// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { AIMessage, HumanMessage, ToolMessage, type BaseMessage } from "@langchain/core/messages";
import { fakeModel } from "@langchain/core/testing";
import { tool } from "@langchain/core/tools";
import { createMiddleware } from "langchain";
import { Command } from "@langchain/langgraph";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { Firewall, HookLabel } from "../src/index.js";
import {
  SAFE_FINAL_MESSAGE, SAFE_OUTPUT_MESSAGE, SAFE_TOOL_MESSAGE, createDeepAgentsMiddleware, createProtectedDeepAgent,
} from "../src/adapters/deepagents.js";
import { gatedFirewall, heldFirewall, settleQueue } from "./held.js";

function modelRequest(messages: unknown[]) {
  return {
    messages,
    state: { messages },
    runtime: { configurable: { thread_id: "conversation-1" } },
  };
}

describe("Deep Agents middleware with parallel", () => {
  it("runs the model while its input is classified", async () => {
    const held = heldFirewall();
    const middleware = createDeepAgentsMiddleware(held.firewall, { parallel: true });

    const response = await middleware.wrapModelCall!(modelRequest([new HumanMessage("question")]) as never, (async () => {
      await held.started;
      held.release();
      return new AIMessage("answer");
    }) as never);

    expect(AIMessage.isInstance(response) && response.content).toBe("answer");
    expect(held.calls.map((call) => call.hook)).toEqual([HookLabel.USER_INPUT, HookLabel.LLM_OUTPUT]);
    expect(held.calls.every((call) => call.conversationId === "conversation-1")).toBe(true);
  });

  it("withholds the model response for a blocked input", async () => {
    const held = heldFirewall(["MALICIOUS"]);
    held.release();
    const middleware = createDeepAgentsMiddleware(held.firewall, { parallel: true });

    const response = await middleware.wrapModelCall!(
      modelRequest([new HumanMessage("attack")]) as never,
      (async () => new AIMessage("leak")) as never,
    );

    expect(AIMessage.isInstance(response) && response.content).toBe(SAFE_OUTPUT_MESSAGE);
    expect(held.calls.map((call) => call.hook)).toEqual([HookLabel.USER_INPUT]);
  });

  it("does not wait for a model that fails after its input is blocked", async () => {
    const held = heldFirewall(["MALICIOUS"]);
    held.release();
    const middleware = createDeepAgentsMiddleware(held.firewall, { parallel: true });

    const response = await middleware.wrapModelCall!(
      modelRequest([new HumanMessage("attack")]) as never,
      (async () => { throw new Error("provider failed"); }) as never,
    );

    expect(AIMessage.isInstance(response) && response.content).toBe(SAFE_OUTPUT_MESSAGE);
  });

  it("decides the blocked-attempt cap before the model runs", async () => {
    const held = heldFirewall(["MALICIOUS", "BENIGN"]);
    held.release();
    const middleware = createDeepAgentsMiddleware(held.firewall, { parallel: true, maxBlockedAttempts: 1 });
    const denied = await middleware.wrapToolCall!(
      { toolCall: { id: "call-1", name: "search", args: { query: "attack" } }, state: { messages: [] }, runtime: {} } as never,
      (async () => new ToolMessage({ content: "unreachable", tool_call_id: "call-1" })) as never,
    );
    const model = vi.fn(async () => new AIMessage("answer"));

    const response = await middleware.wrapModelCall!(
      modelRequest([new HumanMessage("question"), denied]) as never, model as never,
    );

    expect(AIMessage.isInstance(response) && response.content).toBe(SAFE_FINAL_MESSAGE);
    expect(model).not.toHaveBeenCalled();
  });
});

describe("Deep Agents middleware with a queued input check", () => {
  it("classifies the input as it was when the model call started", async () => {
    const gated = gatedFirewall({ maxConcurrent: 1 });
    const occupying = gated.firewall.pending.submit(() => gated.firewall.classify("occupying"));
    await gated.arrived(1);
    const middleware = createDeepAgentsMiddleware(gated.firewall, { parallel: true });
    const question = new HumanMessage("question");

    const response = middleware.wrapModelCall!(modelRequest([question]) as never, (async () => {
      question.content = "rewritten while the check was queued";
      gated.calls[0]!.resolve();
      return new AIMessage("answer");
    }) as never);
    await gated.arrived(2);
    gated.calls[1]!.resolve();
    await gated.arrived(3);
    gated.calls[2]!.resolve();

    expect(AIMessage.isInstance(await response)).toBe(true);
    expect(gated.calls[1]).toMatchObject({
      text: "question",
      options: { hook: HookLabel.USER_INPUT, metadata: { conversationId: "conversation-1" } },
    });
    await occupying;
  });
});

describe("Deep Agents middleware in shadow mode", () => {
  it("classifies an unchanged remote notification once across turns", async () => {
    const held = heldFirewall(["BENIGN"], { mode: "shadow" });
    held.release();
    const middleware = createDeepAgentsMiddleware(held.firewall);
    const notification = new HumanMessage({
      id: "notification-1",
      content: "background task finished",
      additional_kwargs: { lc_source: "async_subagent" },
    });
    const turn = (): Promise<unknown> => middleware.wrapModelCall!(
      modelRequest([notification]) as never, (async () => new AIMessage("answer")) as never,
    ) as Promise<unknown>;

    await turn();
    await held.firewall.flush();
    await turn();
    await held.firewall.flush();

    expect(held.calls.filter((call) => call.hook === HookLabel.TOOL_RESPONSE)).toHaveLength(1);
  });

  it("classifies in the background", async () => {
    const held = heldFirewall(["MALICIOUS"], { mode: "shadow" });
    const events: string[] = [];
    const middleware = createDeepAgentsMiddleware(held.firewall, {
      onClassify: (event) => events.push(event.hook),
    });

    const response = await middleware.wrapModelCall!(
      modelRequest([new HumanMessage("attack")]) as never,
      (async () => new AIMessage("answer")) as never,
    );

    expect(AIMessage.isInstance(response) && response.content).toBe("answer");
    expect(events).toEqual([]);
    held.release();
    await held.firewall.flush();
    expect(events).toEqual([HookLabel.USER_INPUT, HookLabel.LLM_OUTPUT]);
  });
});

function denyingFirewall() {
  const firewall = new Firewall({ apiKey: "sk-test", apiUrl: "https://api.test.invalid/classify" });
  firewall.classify = vi.fn(async (text) => ({
    prediction: text.includes("deny") ? "MALICIOUS" : "BENIGN",
    score: text.includes("deny") ? 0.9 : 0.1,
    threshold: 0.5,
    mode: "block",
  })) as typeof firewall.classify;
  return firewall;
}

function hooksOf(firewall: Firewall): Array<HookLabel | undefined> {
  return vi.mocked(firewall.classify).mock.calls.map(([, options]) => options?.hook);
}

describe("Deep Agents parallel contract", () => {
  it("parallel_input_block_before_model_finishes", async () => {
    const held = heldFirewall(["MALICIOUS"]);
    held.release();
    const middleware = createDeepAgentsMiddleware(held.firewall, { parallel: true });
    const model = vi.fn(() => new Promise<AIMessage>(() => undefined));

    const response = await middleware.wrapModelCall!(modelRequest([new HumanMessage("attack")]) as never, model as never);

    expect(AIMessage.isInstance(response) && response.content).toBe(SAFE_OUTPUT_MESSAGE);
    expect(model).toHaveBeenCalledOnce();
  });

  it("parallel_input_block_after_model_finishes", async () => {
    const held = heldFirewall(["MALICIOUS"]);
    const middleware = createDeepAgentsMiddleware(held.firewall, { parallel: true });
    let finished = false;

    const pending = middleware.wrapModelCall!(modelRequest([new HumanMessage("attack")]) as never, (async () => {
      finished = true;
      return new AIMessage("leak");
    }) as never);
    await held.started;
    await settleQueue();
    expect(finished).toBe(true);
    held.release();

    const response = await pending;
    expect(AIMessage.isInstance(response) && response.content).toBe(SAFE_OUTPUT_MESSAGE);
    expect(held.calls.map((call) => call.hook)).toEqual([HookLabel.USER_INPUT]);
  });

  it("parallel_tool_response_block_replaces_state_and_reruns_model", async () => {
    const firewall = denyingFirewall();
    const search = tool(async () => "deny result", { name: "search", description: "Search", schema: z.object({ query: z.string() }) });
    const model = fakeModel()
      .respondWithTools([{ name: "search", args: { query: "safe" }, id: "call-1" }])
      .respond(new AIMessage("answer from the unchecked result"))
      .respond(new AIMessage("done"));
    const agent = createProtectedDeepAgent(firewall, { model, tools: [search], silmaril: { parallel: true } });

    const output = await agent.invoke({ messages: [new HumanMessage("hello")] }, { configurable: { thread_id: "thread-1" } });

    const contents = output.messages.map((message: BaseMessage) => message.content);
    expect(output.messages.filter(ToolMessage.isInstance).map((message: ToolMessage) => message.content)).toEqual([SAFE_TOOL_MESSAGE]);
    expect(contents).not.toContain("deny result");
    expect(contents).not.toContain("answer from the unchecked result");
    expect(contents.at(-1)).toBe("done");
    expect(model.calls.at(-1)?.messages.filter(ToolMessage.isInstance).map((message: ToolMessage) => message.content))
      .toEqual([SAFE_TOOL_MESSAGE]);
    expect(hooksOf(firewall)).toContain(HookLabel.TOOL_RESPONSE);
  });

  it("parallel_tool_response_block_with_blocked_rerun_shows_only_the_safe_output", async () => {
    const run = async (stream: boolean) => {
      const firewall = denyingFirewall();
      const outer: unknown[] = [];
      const recorder = createMiddleware({
        name: "OuterRecorder",
        wrapModelCall: async (request, handler) => {
          const response = await handler(request);
          outer.push(response.content);
          return response;
        },
      });
      const search = tool(async () => "deny result", { name: "search", description: "Search", schema: z.object({ query: z.string() }) });
      const model = fakeModel()
        .respondWithTools([{ name: "search", args: { query: "safe" }, id: "call-1" }])
        .respond(new AIMessage("answer from the unchecked result"))
        .respond(new AIMessage("deny rerun output"));
      const agent = createProtectedDeepAgent(firewall, {
        model, tools: [search], middleware: [recorder], silmaril: { parallel: true },
      });
      const input = { messages: [new HumanMessage("hello")] };
      const config = { configurable: { thread_id: "thread-1" } };
      if (!stream) return { outer, output: JSON.stringify((await agent.invoke(input, config)).messages) };
      const updates: unknown[] = [];
      for await (const chunk of await agent.stream(input, { ...config, streamMode: "updates" })) updates.push(chunk);
      return { outer, output: JSON.stringify(updates) };
    };

    for (const stream of [false, true]) {
      const { outer, output } = await run(stream);
      expect(outer.at(-1)).toBe(SAFE_OUTPUT_MESSAGE);
      expect(outer).not.toContain("deny rerun output");
      expect(output).not.toContain("deny rerun output");
      if (!stream) expect(output).not.toContain("deny result");
      expect(output).toContain(SAFE_OUTPUT_MESSAGE);
      expect(output).toContain(SAFE_TOOL_MESSAGE);
    }
  });

  it("parallel_tool_response_resume_rechecks_unverified_result", async () => {
    const firewall = denyingFirewall();
    const middleware = createDeepAgentsMiddleware(firewall, { parallel: true });
    const user = new HumanMessage({ content: "hello", id: "user-1" });
    const call = new AIMessage({ content: "", id: "ai-1", tool_calls: [{ id: "call-1", name: "search", args: {} }] });
    const result = new ToolMessage({ content: "deny result", tool_call_id: "call-1", name: "search", id: "tool-1" });
    const seen: unknown[] = [];

    const response = await middleware.wrapModelCall!(modelRequest([user, call, result]) as never, (async (request: { messages: BaseMessage[] }) => {
      seen.push(request.messages.at(-1)?.content);
      return new AIMessage({ content: "done", id: `answer-${seen.length}` });
    }) as never);

    expect(response).toBeInstanceOf(Command);
    const update = (response as Command).update as { messages: BaseMessage[] };
    expect(update.messages.map((message) => [message.id, message.content])).toEqual([["tool-1", SAFE_TOOL_MESSAGE]]);
    expect(seen.at(-1)).toBe(SAFE_TOOL_MESSAGE);
    expect(hooksOf(firewall)).toEqual([HookLabel.TOOL_RESPONSE, HookLabel.USER_INPUT, HookLabel.LLM_OUTPUT]);
  });

  it("parallel_tool_response_joins_at_run_end", async () => {
    const firewall = denyingFirewall();
    const search = tool(async () => "deny result", {
      name: "search", description: "Search", schema: z.object({ query: z.string() }), returnDirect: true,
    });
    const model = fakeModel().respondWithTools([{ name: "search", args: { query: "safe" }, id: "call-1" }]);
    const agent = createProtectedDeepAgent(firewall, { model, tools: [search], silmaril: { parallel: true } });

    const output = await agent.invoke({ messages: [new HumanMessage("hello")] }, { configurable: { thread_id: "thread-1" } });

    expect(output.messages.at(-1)?.content).toBe(SAFE_TOOL_MESSAGE);
  });

  it("parallel_preserves_conversation_order", async () => {
    const gated = gatedFirewall();
    const middleware = createDeepAgentsMiddleware(gated.firewall, { parallel: true });
    const runtime = { configurable: { thread_id: "conversation-1" } };
    const call = middleware.wrapToolCall!(
      { toolCall: { id: "call-1", name: "search", args: { query: "safe" } }, state: { messages: [] }, runtime } as never,
      (async () => new ToolMessage({ content: "result", tool_call_id: "call-1", id: "tool-1" })) as never,
    );
    await gated.arrived(1);
    gated.calls[0]!.resolve();
    const toolResult = await call as ToolMessage;
    await gated.arrived(2);
    const user = new HumanMessage({ content: "hello", id: "user-1" });
    const ai = new AIMessage({ content: "", id: "ai-1", tool_calls: [{ id: "call-1", name: "search", args: {} }] });
    const model = middleware.wrapModelCall!(modelRequest([user, ai, toolResult]) as never, (async () => new AIMessage("done")) as never);
    await settleQueue();
    expect(gated.calls).toHaveLength(2);
    gated.calls[1]!.resolve();
    await gated.arrived(3);
    gated.calls[2]!.resolve();
    await gated.arrived(4);
    gated.calls[3]!.resolve();

    expect(AIMessage.isInstance(await model)).toBe(true);
    expect(gated.calls.map((entry) => entry.options?.hook)).toEqual([
      HookLabel.TOOL_CALL, HookLabel.TOOL_RESPONSE, HookLabel.USER_INPUT, HookLabel.LLM_OUTPUT,
    ]);
  });

  it("model_call_checks_only_new_messages", async () => {
    const firewall = denyingFirewall();
    const middleware = createDeepAgentsMiddleware(firewall, { parallel: true });
    const user = new HumanMessage({ content: "hello", id: "user-1" });
    const answer = (async () => new AIMessage("done")) as never;

    await middleware.wrapModelCall!(modelRequest([user]) as never, answer);
    await middleware.wrapModelCall!(modelRequest([user, new AIMessage("thinking")]) as never, answer);
    await middleware.wrapModelCall!(modelRequest([new HumanMessage("no identity")]) as never, answer);
    await middleware.wrapModelCall!(modelRequest([new HumanMessage("no identity")]) as never, answer);

    expect(hooksOf(firewall)).toEqual([
      HookLabel.USER_INPUT, HookLabel.LLM_OUTPUT, HookLabel.LLM_OUTPUT,
      HookLabel.USER_INPUT, HookLabel.LLM_OUTPUT, HookLabel.USER_INPUT, HookLabel.LLM_OUTPUT,
    ]);
  });

  it("latest_user_is_checked_after_assistant_and_tool_messages", async () => {
    const firewall = denyingFirewall();
    const middleware = createDeepAgentsMiddleware(firewall);
    const call = new AIMessage({ content: "", tool_calls: [{ id: "call-1", name: "search", args: {} }] });
    const result = new ToolMessage({ content: "result", tool_call_id: "call-1" });

    const response = await middleware.wrapModelCall!(
      modelRequest([new HumanMessage({ content: "deny", id: "user-1" }), call, result]) as never,
      (async () => new AIMessage("leak")) as never,
    );

    expect(AIMessage.isInstance(response) && response.content).toBe(SAFE_OUTPUT_MESSAGE);
  });

  it("shadow_classifies_in_background", async () => {
    const held = heldFirewall(["MALICIOUS"], { mode: "shadow" });
    const middleware = createDeepAgentsMiddleware(held.firewall, { parallel: true });
    const user = new HumanMessage({ content: "attack", id: "user-1" });

    const first = await middleware.wrapModelCall!(modelRequest([user]) as never, (async () => new AIMessage("answer")) as never);
    expect(AIMessage.isInstance(first) && first.content).toBe("answer");
    held.release();
    await held.firewall.flush();
    await middleware.wrapModelCall!(modelRequest([user, new AIMessage("more")]) as never, (async () => new AIMessage("answer")) as never);
    await held.firewall.flush();

    expect(held.calls.filter((call) => call.hook === HookLabel.USER_INPUT)).toHaveLength(1);
  });

  it("denial_cap_counts_late_tool_blocks", async () => {
    const firewall = denyingFirewall();
    const search = tool(async () => "deny result", { name: "search", description: "Search", schema: z.object({ query: z.string() }) });
    const model = fakeModel()
      .respondWithTools([{ name: "search", args: { query: "safe" }, id: "call-1" }])
      .respond(new AIMessage("answer from the unchecked result"))
      .respond(new AIMessage("unreachable"));
    const agent = createProtectedDeepAgent(firewall, {
      model, tools: [search], silmaril: { parallel: true, maxBlockedAttempts: 1 },
    });

    const output = await agent.invoke({ messages: [new HumanMessage("hello")] }, { configurable: { thread_id: "thread-1" } });

    const contents = output.messages.map((message: BaseMessage) => message.content);
    expect(contents.at(-1)).toBe(SAFE_FINAL_MESSAGE);
    expect(contents).not.toContain("deny result");
    expect(contents).not.toContain("answer from the unchecked result");
  });

  it("background_check_that_fails_is_classified_again", async () => {
    const firewall = new Firewall({ apiKey: "sk-test", apiUrl: "https://api.test.invalid/classify", mode: "shadow" });
    firewall.classify = vi.fn(async () => { throw new Error("unavailable"); }) as typeof firewall.classify;
    const middleware = createDeepAgentsMiddleware(firewall);
    const user = new HumanMessage({ content: "hello", id: "user-1" });
    const userChecks = (): number => vi.mocked(firewall.classify).mock.calls.filter(([, options]) => options?.hook === HookLabel.USER_INPUT).length;
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);

    await middleware.wrapModelCall!(modelRequest([user]) as never, (async () => new AIMessage("answer")) as never);
    await firewall.flush();
    const afterFirst = userChecks();
    await middleware.wrapModelCall!(modelRequest([user, new AIMessage("more")]) as never, (async () => new AIMessage("answer")) as never);
    await firewall.flush();
    warn.mockRestore();

    expect(afterFirst).toBeGreaterThan(0);
    expect(userChecks()).toBe(afterFirst * 2);
  });

  it("parallel_command_tool_result_is_checked_inline", async () => {
    const firewall = denyingFirewall();
    const middleware = createDeepAgentsMiddleware(firewall, { parallel: true });

    const result = await middleware.wrapToolCall!(
      { toolCall: { id: "call-1", name: "write_files", args: {} }, state: { messages: [] }, runtime: { configurable: { thread_id: "thread-1" } } } as never,
      (async () => new Command({ update: {
        messages: [new ToolMessage({ content: "deny result", tool_call_id: "call-1" })],
        files: { "/notes.txt": "deny contents" },
      } })) as never,
    );

    expect(ToolMessage.isInstance(result) && result.content).toBe(SAFE_TOOL_MESSAGE);
  });

  it("parallel_tool_result_verdict_is_bound_to_its_content", async () => {
    const firewall = denyingFirewall();
    const middleware = createDeepAgentsMiddleware(firewall, { parallel: true });
    await middleware.wrapToolCall!(
      { toolCall: { id: "call-1", name: "search", args: {} }, state: { messages: [] }, runtime: {} } as never,
      (async () => new ToolMessage({ content: "deny result", tool_call_id: "call-1" })) as never,
    );
    const call = new AIMessage({ content: "", tool_calls: [{ id: "call-1", name: "search", args: {} }] });
    const other = new ToolMessage({ content: "clean result", tool_call_id: "call-1", id: "tool-2" });

    const response = await middleware.wrapModelCall!(
      { messages: [new HumanMessage("hello"), call, other], state: { messages: [] }, runtime: {} } as never,
      (async () => new AIMessage("done")) as never,
    );

    expect(AIMessage.isInstance(response) && response.content).toBe("done");
    expect(vi.mocked(firewall.classify).mock.calls.map(([text]) => text)).toContain("clean result");
  });

  it("parallel_cached_blocked_notification_is_replaced_before_the_model_starts", async () => {
    const firewall = denyingFirewall();
    const middleware = createDeepAgentsMiddleware(firewall, { parallel: true });
    const notification = new HumanMessage({
      id: "notification-1",
      content: "deny background result",
      additional_kwargs: { lc_source: "async_subagent" },
    });
    const user = new HumanMessage({ content: "hello", id: "user-1" });
    const seen: unknown[][] = [];
    const model = (async (request: { messages: BaseMessage[] }) => {
      seen.push(request.messages.map((message) => message.content));
      return new AIMessage("done");
    }) as never;

    await middleware.wrapModelCall!(modelRequest([user, notification]) as never, model);
    seen.length = 0;
    await middleware.wrapModelCall!(modelRequest([user, notification, new AIMessage("more")]) as never, model);

    expect(seen).toEqual([["hello", SAFE_TOOL_MESSAGE, "more"]]);
    expect(vi.mocked(firewall.classify).mock.calls.filter(([, options]) => options?.hook === HookLabel.TOOL_RESPONSE)).toHaveLength(1);
  });
});
