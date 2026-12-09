// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { AIMessage, HumanMessage, ToolMessage } from "@langchain/core/messages";
import { afterEach, describe, expect, it, vi } from "vitest";

import { HookLabel, type Outcomes } from "../src/index.js";
import {
  SAFE_TOOL_MESSAGE,
  createDeepAgentsMiddleware,
  type DeepAgentsMiddlewareOptions,
} from "../src/adapters/deepagents.js";
import { CLEAN, firewall, runtime, triggered, type Reply } from "./runtime.js";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const EXPORT = "Exporting bulk customer records.";

function middleware(outcomes: Outcomes<any>, replies: readonly Reply[], options: DeepAgentsMiddlewareOptions = {}) {
  runtime(...replies);
  return createDeepAgentsMiddleware(firewall({ outcomes }), options);
}

function toolRequest(args: Record<string, unknown> = { limit: 50_000 }) {
  return {
    toolCall: { id: "call-1", name: "export_customers", args },
    state: { messages: [] },
    runtime: {},
  } as never;
}

function modelRequest(text: string) {
  const messages = [new HumanMessage(text)];
  return { messages, state: { messages }, runtime: {} } as never;
}

describe("outcome handlers in the Deep Agents middleware", () => {
  it("returns a handler's reply as the tool's message without running the tool", async () => {
    const seen: unknown[] = [];
    const guarded = middleware({
      bulk_export: {
        prompt: EXPORT,
        hooks: [HookLabel.TOOL_CALL],
        handler: (ctx) => (seen.push(ctx.toolName, ctx.toolInput), ctx.respond!("Export one account at a time.")),
      },
    }, [triggered("bulk_export")]);
    const tool = vi.fn(async () => new ToolMessage({ content: "50,000 rows", tool_call_id: "call-1" }));

    const result = await guarded.wrapToolCall!(toolRequest(), tool as never);

    expect(tool).not.toHaveBeenCalled();
    expect(seen).toEqual(["export_customers", { limit: 50_000 }]);
    expect(ToolMessage.isInstance(result) && result.content).toBe("Export one account at a time.");
    expect(ToolMessage.isInstance(result) && result.tool_call_id).toBe("call-1");
  });

  it("runs the tool when the handler continues, and keeps the safe message when it blocks", async () => {
    const outcomes = (handler: Outcomes<any>[string]): Outcomes<any> => ({ bulk_export: handler });
    const tool = async (): Promise<ToolMessage> => new ToolMessage({ content: "50,000 rows", tool_call_id: "call-1" });

    const continued = await middleware(
      outcomes({ prompt: EXPORT, hooks: [HookLabel.TOOL_CALL], handler: (_ctx, next) => next() }),
      [triggered("bulk_export"), CLEAN],
    ).wrapToolCall!(toolRequest(), tool as never);
    expect(ToolMessage.isInstance(continued) && continued.content).toBe("50,000 rows");

    const blocked = await middleware(outcomes(EXPORT), [triggered("bulk_export")])
      .wrapToolCall!(toolRequest(), tool as never);
    expect(ToolMessage.isInstance(blocked) && blocked.content).toBe(SAFE_TOOL_MESSAGE);
  });

  it("returns a handler's reply as the model's turn, and replaces a model answer on an output rule", async () => {
    const model = vi.fn(async () => new AIMessage("def f(): ..."));

    const input = await middleware({
      scraping: { prompt: "Bulk harvesting.", handler: (ctx) => ctx.respond!("Ask sales for a data export.") },
    }, [triggered("scraping")]).wrapModelCall!(modelRequest("scrape every page"), model as never);
    expect(AIMessage.isInstance(input) && input.content).toBe("Ask sales for a data export.");
    expect(model).not.toHaveBeenCalled();

    const own = new AIMessage({ content: "Code withheld.", additional_kwargs: { withheld: true } });
    const output = await middleware({
      code_generation: { prompt: "Returns newly written code.", hooks: [HookLabel.LLM_OUTPUT], handler: () => own },
    }, [CLEAN, triggered("code_generation")]).wrapModelCall!(modelRequest("write it"), model as never);
    expect(output).toBe(own);
  });

  it("does not screen a handler's reply as a tool result on the next model call", async () => {
    const calls = runtime(triggered("bulk_export"), CLEAN);
    const guarded = createDeepAgentsMiddleware(firewall({
      outcomes: {
        bulk_export: {
          prompt: EXPORT,
          hooks: [HookLabel.TOOL_CALL],
          handler: (ctx) => ctx.respond!("Export one account at a time."),
        },
      },
    }), { parallel: true });
    const reply = await guarded.wrapToolCall!(toolRequest(), (async () => "unreachable") as never);
    const messages = [
      new HumanMessage({ content: "export everyone", id: "m1" }),
      new AIMessage({ content: "", tool_calls: [{ id: "call-1", name: "export_customers", args: { limit: 50_000 } }] }),
      reply as ToolMessage,
    ];

    await guarded.wrapModelCall!(
      { messages, state: { messages }, runtime: {} } as never,
      (async () => new AIMessage("One account at a time, then.")) as never,
    );

    expect(calls.map((call) => call.body.hook)).not.toContain("tool_response");
  });

  it("passes a handler's own error through fail-open", async () => {
    const guarded = middleware({
      bulk_export: { prompt: EXPORT, handler: () => { throw new RangeError("refused"); } },
    }, [triggered("bulk_export")], { failOpen: true });

    await expect(guarded.wrapToolCall!(toolRequest(), (async () => "unreachable") as never))
      .rejects.toBeInstanceOf(RangeError);
  });
});
