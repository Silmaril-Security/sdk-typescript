// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { vi } from "vitest";

import { Firewall, type FirewallOptions } from "../src/index.js";
import { allowed, blocked, decisions, type WireDecision } from "./wire.js";

export interface Reply {
  readonly status?: number;
  readonly body: unknown;
}

/** Answers each request with the next reply, repeating the last, and records the request bodies. */
export function runtime(...replies: readonly Reply[]): { url: string; body: Record<string, unknown> }[] {
  const calls: { url: string; body: Record<string, unknown> }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string | URL, init: RequestInit) => {
    const reply = replies[Math.min(calls.length, replies.length - 1)]!;
    calls.push({ url: String(url), body: JSON.parse(init.body as string) as Record<string, unknown> });
    return new Response(JSON.stringify(reply.body), { status: reply.status ?? 200 });
  }));
  return calls;
}

export function verdict(decision: WireDecision): Reply {
  return { body: decisions(decision) };
}

export function triggered(...outcomes: readonly string[]): Reply {
  return verdict(blocked({ outcome: outcomes[0], outcomes }));
}

export const CLEAN = verdict(allowed({ outcomes: null }));

export function firewall(options: Partial<FirewallOptions> = {}): Firewall {
  return new Firewall({ apiKey: "sk-test", apiUrl: "https://firewall.example", ...options });
}
