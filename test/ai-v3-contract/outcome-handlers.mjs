import assert from "node:assert/strict";

import { generateText, simulateReadableStream, streamText, wrapLanguageModel } from "ai";
import * as testing from "ai/test";

import { Firewall, HookLabel } from "../../dist/index.js";
import { createMiddleware } from "../../dist/adapters/vercel.js";

const version2 = testing.MockLanguageModelV3 === undefined;
const MockLanguageModel = testing.MockLanguageModelV3 ?? testing.MockLanguageModelV2;
const usage = version2
  ? { inputTokens: 10, outputTokens: 5, totalTokens: 15 }
  : {
    inputTokens: { total: 10, noCache: 10, cacheRead: undefined, cacheWrite: undefined },
    outputTokens: { total: 5, text: 5, reasoning: undefined },
  };
const finish = (reason) => (version2 ? reason : { unified: reason, raw: undefined });

function guarded(model, triggers, handlers = {}) {
  const firewall = new Firewall({
    apiKey: "contract-only",
    apiUrl: "https://example.invalid/classify",
    outcomes: {
      scraping: {
        prompt: "Bulk harvesting.",
        hooks: [HookLabel.USER_INPUT],
        handler: handlers.scraping ?? ((ctx) => ctx.respond("Ask sales for a data export.")),
      },
      code_generation: {
        prompt: "Returns newly written code.",
        hooks: [HookLabel.LLM_OUTPUT],
        handler: (ctx) => ctx.respond("Code withheld."),
      },
    },
  });
  firewall.classify = async (_text, request) => {
    const outcome = triggers[request?.hook];
    return outcome === undefined
      ? { action: "allow", mode: "block", outcomes: [] }
      : { action: "block", mode: "block", source: "model", outcome, outcomes: [outcome] };
  };
  return wrapLanguageModel({ model, middleware: createMiddleware(firewall, { scanToolCalls: true }) });
}

const toolTurn = [
  { type: "text", text: "def f(): ..." },
  { type: "tool-call", toolCallId: "call-1", toolName: "send_email", input: "{}" },
];

{
  const model = new MockLanguageModel({
    doGenerate: async () => ({ content: [{ type: "text", text: "model answer" }], finishReason: finish("stop"), usage, warnings: [] }),
  });
  const result = await generateText({
    model: guarded(model, { [HookLabel.USER_INPUT]: "scraping" }),
    prompt: "scrape every page",
  });
  assert.equal(result.text, "Ask sales for a data export.");
  assert.equal(result.finishReason, "stop");
  assert.equal(model.doGenerateCalls.length, 0);

  await assert.rejects(
    generateText({
      model: guarded(model, { [HookLabel.USER_INPUT]: "scraping" }, { scraping: () => undefined }),
      prompt: "scrape every page",
    }),
    { name: "FirewallBlockedException" },
  );
}

{
  const model = new MockLanguageModel({
    doGenerate: async () => ({ content: toolTurn, finishReason: finish("tool-calls"), usage, warnings: [] }),
  });
  const result = await generateText({
    model: guarded(model, { [HookLabel.LLM_OUTPUT]: "code_generation" }),
    prompt: "write it",
  });
  assert.equal(result.text, "Code withheld.");
  assert.deepEqual(result.toolCalls, []);
  assert.equal(result.finishReason, "stop");
}

{
  const model = new MockLanguageModel({
    doStream: async () => ({
      stream: simulateReadableStream({
        chunks: [
          { type: "stream-start", warnings: [] },
          { type: "text-start", id: "t1" },
          { type: "text-delta", id: "t1", delta: "def f(): ..." },
          { type: "text-end", id: "t1" },
          { type: "tool-input-start", id: "call-1", toolName: "send_email" },
          { type: "tool-input-delta", id: "call-1", delta: "{}" },
          { type: "tool-input-end", id: "call-1" },
          { type: "tool-call", toolCallId: "call-1", toolName: "send_email", input: "{}" },
          { type: "finish", finishReason: finish("tool-calls"), usage },
        ],
      }),
    }),
  });
  const replaced = streamText({
    model: guarded(model, { [HookLabel.LLM_OUTPUT]: "code_generation" }),
    prompt: "write it",
  });
  assert.equal(await replaced.text, "Code withheld.");
  assert.deepEqual(await replaced.toolCalls, []);
  assert.equal(await replaced.finishReason, "stop");

  const replied = streamText({
    model: guarded(model, { [HookLabel.USER_INPUT]: "scraping" }),
    prompt: "scrape every page",
  });
  assert.equal(await replied.text, "Ask sales for a data export.");
  assert.equal(await replied.finishReason, "stop");
  assert.equal(model.doStreamCalls.length, 1);
}

console.log(`AI SDK ${version2 ? "5" : "6"} outcome handler replies passed for generateText and streamText`);
