// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import type { FirewallMode } from "../types.js";

const REMEMBERED_LIMIT = 1024;

export interface KeyedMessage {
  id?: string | undefined;
  content?: unknown;
  additional_kwargs?: Record<string, unknown> | undefined;
}

/** A bounded map that evicts its least recently used entry. */
export class Remembered<V> {
  private readonly entries = new Map<string, V>();

  get(key: string | undefined): V | undefined {
    if (key === undefined || !this.entries.has(key)) return undefined;
    const value = this.entries.get(key)!;
    this.set(key, value);
    return value;
  }

  set(key: string, value: V): void {
    this.entries.delete(key);
    this.entries.set(key, value);
    while (this.entries.size > REMEMBERED_LIMIT) this.entries.delete(this.entries.keys().next().value!);
  }

  take(key: string): V | undefined {
    const value = this.entries.get(key);
    this.entries.delete(key);
    return value;
  }
}

/** Identify a message's verdict by thread, message ID, content digest and local mode. */
export async function verdictKey(
  message: KeyedMessage,
  threadId: string | undefined,
  mode: FirewallMode | undefined,
): Promise<string | undefined> {
  if (!threadId || !message.id) return undefined;
  try {
    const payload = JSON.stringify([message.content, message.additional_kwargs]);
    const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(payload));
    const hash = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
    return JSON.stringify([threadId, message.id, hash, mode]);
  } catch {
    // Unserializable messages or unavailable hashing always receive a fresh check.
    return undefined;
  }
}
