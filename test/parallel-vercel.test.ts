// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { getEventListeners } from "node:events";

import type { LanguageModelV3 } from "@ai-sdk/provider";
import { wrapLanguageModel } from "ai";
import { describe, expect, it, vi } from "vitest";

import {
  FirewallBlockedException,
  HookLabel,
  type Firewall,
  type MiddlewareOptions,
} from "../src/index.js";
import { createMiddleware } from "../src/adapters/vercel.js";
import { createMiddlewareV4 } from "../src/adapters/vercel-v4.js";
import { gatedFirewall, heldFirewall, settleQueue } from "./held.js";

const PROMPT = [{ role: "user", content: [{ type: "text", text: "question" }] }];

function emptyStream(onCancel: () => void): ReadableStream<never> {
  return new ReadableStream<never>({ cancel: onCancel });
}

describe("Vercel middleware defaults", () => {
  it("classifies generated text returned as content parts", async () => {
    const held = heldFirewall(["allow", "block"]);
    held.release();

    const outcome = createMiddleware(held.firewall).wrapGenerate({
      params: { prompt: PROMPT },
      doGenerate: async () => ({ content: [{ type: "text", text: "leaked " }, { type: "text", text: "secret" }] }),
    });

    await expect(outcome).rejects.toMatchObject({ hook: HookLabel.LLM_OUTPUT });
    expect(held.calls.map((call) => call.text)).toEqual(["question", "leaked secret"]);
  });

  it("classifies tool calls returned as content parts", async () => {
    const held = heldFirewall(["allow", "block"]);
    held.release();

    const outcome = createMiddleware(held.firewall, { scanToolCalls: true }).wrapGenerate({
      params: { prompt: PROMPT },
      doGenerate: async () => ({
        content: [{ type: "tool-call", toolCallId: "call-1", toolName: "send_email", input: "{\"to\":\"all\"}" }],
      }),
    });

    await expect(outcome).rejects.toMatchObject({ hook: HookLabel.TOOL_CALL, toolName: "send_email" });
  });

  it("classifies AI SDK 7 output without options", async () => {
    const held = heldFirewall();
    held.release();

    await createMiddlewareV4(held.firewall).wrapGenerate({
      params: { prompt: PROMPT },
      doGenerate: async () => ({ content: [{ type: "text", text: "answer" }] }),
    });

    expect(held.calls.map((call) => call.hook)).toEqual([HookLabel.USER_INPUT, HookLabel.LLM_OUTPUT]);
  });
});

interface AnyMiddleware {
  transformParams: <P extends { abortSignal?: AbortSignal }>(args: { params: P }) => Promise<P>;
  wrapGenerate: (args: never) => Promise<unknown>;
  wrapStream: (args: never) => Promise<unknown>;
}

type Create = (firewall: Firewall, options: MiddlewareOptions) => AnyMiddleware;

describe("Vercel middleware wrapped by the AI SDK", () => {
  it("aborts the model call the SDK started when a parallel input check blocks", async () => {
    const held = heldFirewall(["block"]);
    held.release();
    let upstream: AbortSignal | undefined;
    const model = wrapLanguageModel({
      model: {
        specificationVersion: "v3",
        provider: "test",
        modelId: "test",
        supportedUrls: {},
        doGenerate: (options: { abortSignal?: AbortSignal }) => {
          upstream = options.abortSignal;
          return new Promise(() => undefined);
        },
      } as unknown as LanguageModelV3,
      middleware: createMiddleware(held.firewall, { parallel: true }),
    });

    await expect(model.doGenerate({ prompt: PROMPT } as never)).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(upstream?.reason).toBeInstanceOf(FirewallBlockedException);
  });
});

describe.each<[string, Create]>([
  ["v3", createMiddleware as Create],
  ["v4", createMiddlewareV4 as Create],
])("Vercel %s middleware with parallel", (_name, create) => {
  it("generates while the input is classified", async () => {
    const held = heldFirewall();
    const middleware = create(held.firewall, { parallel: true, scanOutput: false });

    const result = await middleware.wrapGenerate({
      params: { prompt: PROMPT },
      doGenerate: async () => {
        await held.started;
        held.release();
        return { content: [{ type: "text", text: "answer" }] };
      },
    } as never);

    expect(result).toMatchObject({ content: [{ type: "text", text: "answer" }] });
    expect(held.calls.map((call) => call.hook)).toEqual([HookLabel.USER_INPUT]);
  });

  it("keeps its checks within the client's in-flight limit", async () => {
    const gated = gatedFirewall({ maxConcurrent: 1 });
    const occupying = gated.firewall.pending.submit(() => gated.firewall.classify("occupying"));
    await gated.arrived(1);
    const doGenerate = vi.fn(async () => ({ content: [{ type: "text", text: "answer" }] }));

    const generation = create(gated.firewall, { parallel: true, scanOutput: false }).wrapGenerate({
      params: { prompt: PROMPT }, doGenerate,
    } as never);
    await settleQueue();
    expect(doGenerate).toHaveBeenCalledOnce();
    expect(gated.calls.map((call) => call.text)).toEqual(["occupying"]);

    gated.calls[0]!.resolve();
    await gated.arrived(2);
    gated.calls[1]!.resolve();
    await expect(generation).resolves.toMatchObject({ content: [{ type: "text", text: "answer" }] });
    await occupying;
  });

  it("runs one check at a time across concurrent calls at an in-flight limit of one", async () => {
    const gated = gatedFirewall({ maxConcurrent: 1 });
    const middleware = create(gated.firewall, { parallel: true, scanOutput: false });
    const doGenerate = vi.fn(async () => ({ content: [{ type: "text", text: "answer" }] }));

    const generations = [1, 2, 3].map(() => middleware.wrapGenerate({
      params: { prompt: PROMPT }, doGenerate,
    } as never));
    for (let count = 1; count <= 3; count++) {
      await gated.arrived(count);
      await settleQueue();
      expect(gated.calls).toHaveLength(count);
      gated.calls[count - 1]!.resolve();
    }

    await Promise.all(generations);
    expect(doGenerate).toHaveBeenCalledTimes(3);
  });

  it("withholds the generation of a blocked input", async () => {
    const held = heldFirewall(["block"]);
    held.release();
    const doGenerate = vi.fn(async () => ({ content: [{ type: "text", text: "leak" }] }));

    const outcome = create(held.firewall, { parallel: true }).wrapGenerate({
      params: { prompt: PROMPT }, doGenerate,
    } as never);

    await expect(outcome).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(doGenerate).toHaveBeenCalledOnce();
  });

  it("aborts a model call that started before its input was blocked, and not the caller's signal", async () => {
    const held = heldFirewall(["block"]);
    held.release();
    const middleware = create(held.firewall, { parallel: true });
    const caller = new AbortController();
    const params = await middleware.transformParams({ params: { prompt: PROMPT, abortSignal: caller.signal } });

    const outcome = middleware.wrapGenerate({
      params, doGenerate: () => new Promise(() => undefined),
    } as never);

    await expect(outcome).rejects.toBeInstanceOf(FirewallBlockedException);
    expect(params.abortSignal.reason).toBeInstanceOf(FirewallBlockedException);
    expect(caller.signal.aborted).toBe(false);
  });

  it("stops following the caller's signal once a call settles where AbortSignal.any is missing", async () => {
    const any = Object.getOwnPropertyDescriptor(AbortSignal, "any")!;
    Object.defineProperty(AbortSignal, "any", { value: undefined, configurable: true });
    try {
      const held = heldFirewall();
      held.release();
      const middleware = create(held.firewall, { parallel: true, scanOutput: false });
      const caller = new AbortController();
      const listening = () => getEventListeners(caller.signal, "abort").length;
      const linked = () => middleware.transformParams({ params: { prompt: PROMPT, abortSignal: caller.signal } });
      const parts = () => new ReadableStream({
        start(controller) {
          controller.enqueue({ type: "text-delta", id: "1", delta: "answer" });
          controller.close();
        },
      });

      await middleware.wrapGenerate({
        params: await linked(), doGenerate: async () => ({ content: [{ type: "text", text: "answer" }] }),
      } as never);
      await expect(middleware.wrapGenerate({
        params: await linked(), doGenerate: async () => { throw new Error("provider down"); },
      } as never)).rejects.toThrow("provider down");
      expect(listening()).toBe(0);

      const finishedProvider = parts();
      const read = (await middleware.wrapStream({ params: await linked(), doStream: async () => ({ stream: finishedProvider }) } as never)) as {
        stream: ReadableStream<unknown>;
      };
      expect(listening()).toBe(1);
      const delivered: unknown[] = [];
      for await (const part of read.stream as unknown as AsyncIterable<unknown>) delivered.push(part);
      expect(delivered).toEqual([{ type: "text-delta", id: "1", delta: "answer" }]);
      expect(listening()).toBe(0);

      expect(finishedProvider.locked).toBe(false);

      const cancelledProvider = parts();
      const cancelled = (await middleware.wrapStream({ params: await linked(), doStream: async () => ({ stream: cancelledProvider }) } as never)) as {
        stream: ReadableStream<unknown>;
      };
      await cancelled.stream.cancel();
      expect(cancelledProvider.locked).toBe(false);
      expect(listening()).toBe(0);

      const streaming = await linked();
      let upstream!: ReadableStreamDefaultController<unknown>;
      await middleware.wrapStream({
        params: streaming,
        doStream: async () => ({ stream: new ReadableStream({ start(controller) { upstream = controller; } }) }),
      } as never);
      caller.abort(new Error("caller stopped"));
      expect(streaming.abortSignal.reason).toEqual(new Error("caller stopped"));
      upstream.close();
    } finally {
      Object.defineProperty(AbortSignal, "any", any);
    }
  });

  it("keeps the model call following the caller's signal", async () => {
    const middleware = create(heldFirewall().firewall, { parallel: true });
    const caller = new AbortController();
    const params = await middleware.transformParams({ params: { prompt: PROMPT, abortSignal: caller.signal } });
    const unsignalled = await middleware.transformParams<{ prompt: typeof PROMPT; abortSignal?: AbortSignal }>({
      params: { prompt: PROMPT },
    });

    caller.abort(new Error("caller stopped"));

    expect(params.abortSignal.reason).toEqual(new Error("caller stopped"));
    expect(unsignalled.abortSignal?.aborted).toBe(false);
  });

  it("cancels a stream that started before its input was blocked", async () => {
    const held = heldFirewall(["block"]);
    held.release();
    let cancelled!: () => void;
    const cancellation = new Promise<void>((resolve) => { cancelled = resolve; });

    const outcome = create(held.firewall, { parallel: true }).wrapStream({
      params: { prompt: PROMPT },
      doStream: async () => ({ stream: emptyStream(cancelled) }),
    } as never);

    await expect(outcome).rejects.toBeInstanceOf(FirewallBlockedException);
    await cancellation;
  });

  it("still reports the input verdict when the model call beside the check fails first", async () => {
    const gated = gatedFirewall();
    const onClassify = vi.fn();
    const onBlocked = vi.fn();
    const middleware = create(gated.firewall, { parallel: true, onClassify, onBlocked });
    const params = await middleware.transformParams<{ prompt: typeof PROMPT; abortSignal?: AbortSignal }>({
      params: { prompt: PROMPT },
    });

    await expect(middleware.wrapGenerate({
      params, doGenerate: async () => { throw new Error("provider down"); },
    } as never)).rejects.toThrow("provider down");
    await gated.arrived(1);
    gated.calls[0]!.resolve("block");
    await settleQueue();

    expect(params.abortSignal?.aborted).toBe(false);
    expect(onClassify).toHaveBeenCalledWith(expect.objectContaining({ hook: HookLabel.USER_INPUT, blocked: true }));
    expect(onBlocked).toHaveBeenCalledOnce();
  });
});

describe.each<[string, Create]>([
  ["v3", createMiddleware as Create],
  ["v4", createMiddlewareV4 as Create],
])("Vercel %s middleware in Shadow and Warn", (_name, create) => {
  it.each(["shadow", "warn"] as const)("shadow_classifies_in_background (%s)", async (mode) => {
    const held = heldFirewall(["block"]);
    const events: string[] = [];
    const middleware = create(held.firewall, { mode, scanOutput: false, onClassify: (event) => events.push(event.hook) });

    const result = await middleware.wrapGenerate({
      params: { prompt: PROMPT },
      doGenerate: async () => ({ content: [{ type: "text", text: "answer" }] }),
    } as never);

    expect(result).toMatchObject({ content: [{ type: "text", text: "answer" }] });
    expect(events).toEqual([]);
    held.release();
    await held.firewall.flush();
    expect(events).toEqual([HookLabel.USER_INPUT]);
  });

  it("keeps Shadow inline when failures must surface", async () => {
    const held = heldFirewall();
    held.firewall.classify = vi.fn(async () => { throw new Error("unavailable"); }) as typeof held.firewall.classify;
    const middleware = create(held.firewall, { mode: "shadow", failOpen: false, scanOutput: false });

    await expect(middleware.wrapGenerate({
      params: { prompt: PROMPT },
      doGenerate: async () => ({ content: [{ type: "text", text: "answer" }] }),
    } as never)).rejects.toThrow("unavailable");
  });
});
