import assert from "node:assert/strict";

import { generateText, simulateReadableStream, streamText, wrapLanguageModel } from "ai";
import { MockLanguageModelV4 } from "ai/test";

import { Firewall, HookLabel } from "../../dist/index.js";
import { createMiddlewareV4 } from "../../dist/adapters/vercel-v4.js";

const usage = {
  inputTokens: { total: 10, noCache: 10, cacheRead: undefined, cacheWrite: undefined },
  outputTokens: { total: 5, text: 5, reasoning: undefined },
};
const stop = { unified: "stop", raw: undefined };

function guarded(model, triggers, options = {}) {
  const firewall = new Firewall({
    apiKey: "contract-only",
    apiUrl: "https://example.invalid/classify",
    outcomes: {
      scraping: {
        prompt: "Bulk harvesting.",
        hooks: [HookLabel.USER_INPUT],
        handler: (ctx) => ctx.respond("Ask sales for a data export."),
      },
      code_generation: {
        prompt: "Returns newly written code.",
        hooks: [HookLabel.LLM_OUTPUT],
        handler: (ctx) => ctx.respond("Code withheld."),
      },
      bulk_export: {
        prompt: "Exporting bulk customer records.",
        hooks: [HookLabel.TOOL_CALL],
        handler: (ctx) => ctx.respond({ ok: false, tool: ctx.toolName }),
      },
    },
  });
  firewall.classify = async (_text, request) => {
    const outcome = triggers[request?.hook];
    return outcome === undefined
      ? { action: "allow", mode: "block", outcomes: [] }
      : { action: "block", mode: "block", source: "model", outcome, outcomes: [outcome] };
  };
  return wrapLanguageModel({ model, middleware: createMiddlewareV4(firewall, { scanToolCalls: true, ...options }) });
}

const answering = (content, finishReason = stop) => new MockLanguageModelV4({
  doGenerate: [{ content, finishReason, usage, warnings: [] }],
});

{
  const model = answering([{ type: "text", text: "model answer" }]);
  const result = await generateText({
    model: guarded(model, { [HookLabel.USER_INPUT]: "scraping" }),
    prompt: "scrape every page",
  });
  assert.equal(result.text, "Ask sales for a data export.");
  assert.equal(result.finishReason, "stop");
  assert.equal(model.doGenerateCalls.length, 0);
}

{
  const result = await generateText({
    model: guarded(answering([{ type: "text", text: "def f(): ..." }]), { [HookLabel.LLM_OUTPUT]: "code_generation" }),
    prompt: "write it",
  });
  assert.equal(result.text, "Code withheld.");
}

{
  const result = await generateText({
    model: guarded(
      answering(
        [{ type: "tool-call", toolCallId: "call-1", toolName: "export_customers", input: "{}" }],
        { unified: "tool-calls", raw: undefined },
      ),
      { [HookLabel.TOOL_CALL]: "bulk_export" },
    ),
    prompt: "export everyone",
  });
  assert.deepEqual(result.toolCalls, []);
  assert.equal(result.finishReason, "stop");
  assert.equal(result.text, "{\"ok\":false,\"tool\":\"export_customers\"}");
}

{
  const model = new MockLanguageModelV4({
    doStream: async () => ({
      stream: simulateReadableStream({
        chunks: [
          { type: "stream-start", warnings: [] },
          { type: "text-start", id: "t1" },
          { type: "text-delta", id: "t1", delta: "def " },
          { type: "text-delta", id: "t1", delta: "f(): ..." },
          { type: "text-end", id: "t1" },
          { type: "finish", finishReason: stop, usage },
        ],
      }),
    }),
  });
  const replaced = streamText({
    model: guarded(model, { [HookLabel.LLM_OUTPUT]: "code_generation" }),
    prompt: "write it",
  });
  assert.equal(await replaced.text, "Code withheld.");

  const replied = streamText({
    model: guarded(model, { [HookLabel.USER_INPUT]: "scraping" }),
    prompt: "scrape every page",
  });
  assert.equal(await replied.text, "Ask sales for a data export.");
  assert.equal(await replied.finishReason, "stop");
  assert.equal(model.doStreamCalls.length, 1);
}

console.log("AI SDK 7 outcome handler replies passed for generateText and streamText");
