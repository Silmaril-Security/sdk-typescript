// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { AIMessage, HumanMessage } from "@langchain/core/messages";
import { ensureConfig } from "@langchain/core/runnables";
import { fakeModel } from "@langchain/core/testing";
import { FakeListChatModel } from "@langchain/core/utils/testing";
import { createAgent } from "langchain";
import { afterEach, expect, it, vi } from "vitest";

import { createDeepAgentsMiddleware } from "../src/adapters/deepagents.js";
import { protectLangChainRunnable } from "../src/adapters/langchain.js";
import { CLEAN, firewall, runtime } from "./runtime.js";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

for (const adapter of ["LangChain", "Deep Agents"]) {
  it.each([false, true])(`${adapter} passes cancellation to foreground checks (parallel=%s)`, async (parallel) => {
    runtime(CLEAN);
    const caller = new AbortController();
    const client = firewall({ mode: "block" });
    const expected: Array<AbortSignal | undefined> = [];
    const classify = client.classify.bind(client);
    const checks = vi.spyOn(client, "classify").mockImplementation((text, request) => {
      expected.push(adapter === "LangChain" ? caller.signal : ensureConfig().signal);
      return classify(text, request);
    });
    const submitted = vi.spyOn(client.pending, "submit");
    const config = { signal: caller.signal };
    if (adapter === "LangChain") {
      const model = new FakeListChatModel({ responses: ["Friday"] });
      const runnable = await protectLangChainRunnable(client, model, { parallel });
      await runnable.invoke("What day is it?", config);
    } else {
      const model = fakeModel().respond(new AIMessage("Friday"));
      const middleware = createDeepAgentsMiddleware(client, { parallel });
      await createAgent({ model, tools: [], middleware: [middleware] })
        .invoke({ messages: [new HumanMessage("What day is it?")] }, config);
    }

    const signals = checks.mock.calls.map(([, request]) => request?.signal);
    expect(signals.length).toBeGreaterThan(0);
    for (const [index, signal] of signals.entries()) {
      expect(signal).toBeDefined();
      expect(signal).toBe(expected[index]);
      if (parallel) expect(submitted.mock.calls[index]?.[2]).toBe(signal);
    }
  });
}
