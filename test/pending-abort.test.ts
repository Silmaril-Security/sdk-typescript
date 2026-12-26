// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { describe, expect, it } from "vitest";

import { PendingVerdicts } from "../src/pending.js";

const outcome = (pending: Promise<unknown>): Promise<string> => Promise.race([
  pending.then(() => "resolved", () => "rejected"),
  new Promise<string>((resolve) => setTimeout(() => resolve("pending"), 20)),
]);

describe("PendingVerdicts", () => {
  it("reserves conversation capacity for background work", async () => {
    const queue = new PendingVerdicts(2, 1);
    let release!: () => void;
    const held = new Promise<void>((resolve) => { release = resolve; });
    const foreground = queue.submit(() => held, "same");
    const first = queue.observe(async () => "first", "same");
    const second = queue.observe(async () => "second", "same");
    release();
    await foreground;
    await expect(first).resolves.toBe("first");
    await expect(second).resolves.toBeUndefined();
  });

  it.each(Array.from({ length: 12 }, (_, ticks) => ticks))(
    "stops a check aborted %i microtasks after its predecessor hands over the only slot",
    async (ticks) => {
      const queue = new PendingVerdicts(1, 1);
      let finishPredecessor!: () => void;
      let releaseHolder!: () => void;
      const predecessor = queue.submit(
        () => new Promise<void>((resolve) => { finishPredecessor = resolve; }),
        "conversation",
      );
      await Promise.resolve();
      const holder = queue.submit(() => new Promise<void>((resolve) => { releaseHolder = resolve; }));
      const controller = new AbortController();
      const cancelled = queue.submit(async () => "sent", "conversation", controller.signal);

      finishPredecessor();
      await predecessor;
      for (let tick = 0; tick < ticks; tick++) {
        await Promise.resolve();
      }
      controller.abort(new Error("caller stopped"));

      expect(await outcome(cancelled)).toBe("rejected");
      expect(await outcome(queue.observe(async () => "later", "conversation"))).toBe("pending");
      releaseHolder();
      await holder;
      await queue.drain();
    },
  );
});
