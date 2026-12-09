// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { AIMessage, AIMessageChunk } from "@langchain/core/messages";
import { FakeListChatModel } from "@langchain/core/utils/testing";
import { afterEach, describe, expect, it, vi } from "vitest";

import { FirewallBlockedException, HookLabel, type LangChainAdapterOptions, type Outcomes } from "../src/index.js";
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
});

describe("outcome handlers on a bare LangChain callback handler", () => {
  it("blocks when a handler returns without next(), because a callback cannot replace a result", async () => {
    runtime(triggered("scraping"));
    let offered: unknown = "unset";
    const handler = await createLangChainHandler(firewall({
      outcomes: {
        scraping: { prompt: SCRAPING, handler: (ctx) => { offered = ctx.respond; return "ignored"; } },
      },
    }));
    const model = new CountingModel({ responses: ["model answer"] });

    await expect(model.invoke("scrape every page", { callbacks: [handler] }))
      .rejects.toBeInstanceOf(FirewallBlockedException);
    expect(offered).toBeUndefined();
    expect(model.generations).toBe(0);
  });
});
