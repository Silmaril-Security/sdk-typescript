// This suite intentionally imports only LangChain core. It also runs against
// the supported minimum core version without LangGraph or Deep Agents APIs.
import { AIMessage, ToolMessage } from "@langchain/core/messages";
import { tool } from "@langchain/core/tools";
import { FakeListChatModel } from "@langchain/core/utils/testing";
import { RunnableBinding, RunnableLambda } from "@langchain/core/runnables";
import { describe, expect, it, vi } from "vitest";

import { ALL_HOOKS, Firewall, HookLabel } from "../src/index.js";
import { protectLangChainRunnable } from "../src/adapters/langchain.js";

describe("minimum LangChain compatibility", () => {
  it("replies to a protected tool's tool call with its ToolMessage", async () => {
    const fw = new Firewall({
      apiKey: "test",
      apiUrl: "https://test.invalid/classify",
      outcomes: {
        bulk_export: { prompt: "Exports customer rows.", hooks: [HookLabel.TOOL_CALL], handler: (ctx) => ctx.respond("Denied.") },
      },
    });
    fw.classify = vi.fn(async () => ({
      action: "block", mode: "block", source: "model", outcome: "bulk_export", outcomes: ["bulk_export"],
    })) as typeof fw.classify;
    const exportCustomers = tool(async () => "rows", {
      name: "export_customers",
      description: "Export customer records.",
      schema: { type: "object", properties: { limit: { type: "number" } } },
    });

    const reply = await (await protectLangChainRunnable(fw, exportCustomers))
      .invoke({ name: "export_customers", args: { limit: 5 }, id: "call-1", type: "tool_call" });

    expect(reply).toBeInstanceOf(ToolMessage);
    expect(reply).toMatchObject({ content: "Denied.", tool_call_id: "call-1" });
  });

  it("keeps native identity across reusable nested runnable/model executions", async () => {
    const fw = new Firewall({ apiKey: "test", apiUrl: "https://test.invalid/classify" });
    const ids: unknown[] = [];
    fw.classify = vi.fn(async (_text, options) => {
      ids.push(options?.metadata?.conversationId);
      return { action: "allow", mode: "block" };
    }) as typeof fw.classify;
    class Model extends FakeListChatModel {
      override async _generate() {
        return { generations: [{ text: "result", message: new AIMessage("result") }] };
      }
    }
    const model = await protectLangChainRunnable(fw, new Model({ responses: ["result"] }), { hooks: ALL_HOOKS });
    const runnable = RunnableLambda.from(async (input: string, config) => model.invoke(input, config));
    for (const thread of ["a", "b", undefined]) {
      const first = ids.length;
      const result = await runnable.invoke("hello", {
        ...(thread === undefined ? {} : { configurable: { thread_id: thread } }),
      });
      expect(result).toBeInstanceOf(AIMessage);
      expect(ids.slice(first)).toEqual([thread, thread]);
    }
  });
});


it("resolves saved native defaults and dynamic factories before protection on minimum core", async () => {
  const fw = new Firewall({ apiKey: "test", apiUrl: "https://test.invalid/classify" });
  const ids: unknown[] = [];
  fw.classify = vi.fn(async (_text, options) => {
    ids.push(options?.metadata?.conversationId);
    return { action: "allow", mode: "block" };
  }) as typeof fw.classify;
  const native = new FakeListChatModel({ responses: ["result"] });
  const saved = await protectLangChainRunnable(fw, native.withConfig({ configurable: { thread_id: "saved" } }));
  await saved.invoke("hello");
  expect(ids).toEqual(["saved", "saved"]);
  const factory = vi.fn(() => ({ configurable: { thread_id: "dynamic" } }));
  const dynamic = await protectLangChainRunnable(fw, new RunnableBinding({ bound: native, config: {}, configFactories: [factory] }));
  await dynamic.invoke("hello");
  expect(ids).toEqual(["saved", "saved", "dynamic", "dynamic"]);
  expect(factory).toHaveBeenCalledTimes(1);
});
