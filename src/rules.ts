// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { FirewallMiddlewareError } from "./exceptions.js";
import { HookLabel } from "./hooks.js";
import { digest } from "./verdicts.js";
import type { BlockResult, OutcomeContext, OutcomeHandler, Outcomes } from "./types.js";

const SLUG = /^[a-z][a-z0-9_]{0,63}$/;
const LONE_SURROGATE = /\p{Cs}/u;
const HOOKS = new Set<string>(Object.values(HookLabel).filter((hook) => hook !== HookLabel.UNKNOWN));

interface Rule {
  readonly prompt?: string;
  readonly hooks?: ReadonlySet<HookLabel>;
  readonly handler?: OutcomeHandler<any>;
}

/** Rules by slug, in declaration order. */
export type Rules = ReadonlyMap<string, Rule>;

/** A copy of outcome rules that later changes to the caller's objects cannot reach. */
export function snapshotOutcomes<TResult>(outcomes: Outcomes<TResult> | undefined): Outcomes<TResult> | undefined {
  if (outcomes === undefined || outcomes === null) return undefined;
  return Object.freeze(Object.fromEntries(Object.entries(outcomes).map(([slug, rule]) => [
    slug,
    typeof rule !== "object" || rule === null || Array.isArray(rule) ? rule : Object.freeze({
      ...rule,
      ...(Array.isArray(rule.hooks) ? { hooks: Object.freeze([...rule.hooks]) } : {}),
    }),
  ])));
}

/** Options whose outcome rules are a snapshot. */
export function withOutcomeSnapshot<TOptions extends { readonly outcomes?: Outcomes<any> }>(options: TOptions): TOptions {
  return options.outcomes === undefined || options.outcomes === null
    ? { ...options, outcomes: undefined }
    : { ...options, outcomes: snapshotOutcomes(options.outcomes) };
}

/** Merge outcome layers in order: a later layer adds rules and replaces a slug it repeats, in place. */
export function mergeOutcomes(...layers: readonly (Outcomes<any> | undefined)[]): Rules {
  const rules = new Map<string, Rule>();
  for (const layer of layers) {
    for (const [slug, declared] of Object.entries(layer ?? {})) {
      if (typeof declared !== "string" && (typeof declared !== "object" || declared === null || Array.isArray(declared))) {
        throw new Error(`Firewall: outcome ${JSON.stringify(slug)} must be a prompt string or a rule object`);
      }
      const rule = validRule(slug, typeof declared === "string" ? { prompt: declared } : declared);
      if (rule.prompt === undefined && rules.get(slug)?.prompt !== undefined) {
        throw new Error(`Firewall: custom outcome ${slug} needs a prompt; an earlier layer declares it with one`);
      }
      rules.set(slug, rule);
    }
  }
  return rules;
}

function validRule(slug: string, { prompt, hooks, handler }: Exclude<Outcomes<any>[string], string>): Rule {
  if (!SLUG.test(slug)) {
    throw new Error(`Firewall: ${JSON.stringify(slug)} is not a usable outcome slug`);
  }
  if (prompt === undefined) {
    if (handler === undefined) {
      throw new Error(`Firewall: outcome ${slug} needs a prompt or a handler`);
    }
  } else if (typeof prompt !== "string" || prompt.trim() === "") {
    throw new Error(`Firewall: custom outcome ${slug} needs a non-blank prompt`);
  } else if (LONE_SURROGATE.test(prompt)) {
    throw new Error(`Firewall: custom outcome ${slug} prompt is not valid Unicode text`);
  }
  if (
    hooks !== undefined
    && (!Array.isArray(hooks) || hooks.length === 0 || !hooks.every((hook) => HOOKS.has(hook)))
  ) {
    throw new Error(`Firewall: outcome ${slug} hooks must be a non-empty list of hook labels`);
  }
  if (handler !== undefined && typeof handler !== "function") {
    throw new Error(`Firewall: outcome ${slug} handler must be a function`);
  }
  return {
    ...(prompt === undefined ? {} : { prompt }),
    ...(hooks === undefined ? {} : { hooks: new Set(hooks) }),
    ...(handler === undefined ? {} : { handler }),
  };
}

/** The rules that apply to a call with this hook. A rule that names hooks applies only to those. */
export function rulesFor(rules: Rules, hook: HookLabel | undefined): Rules {
  const limited = hook === undefined
    ? [...rules].find(([, rule]) => rule.hooks !== undefined && rule.prompt !== undefined)
    : undefined;
  if (limited !== undefined) {
    throw new Error(`Firewall: custom outcome ${JSON.stringify(limited[0])} is limited to hooks; pass a hook`);
  }
  return new Map(
    [...rules].filter(([, rule]) => rule.hooks === undefined || (hook !== undefined && rule.hooks.has(hook))),
  );
}

/** The flat `{ slug: prompt }` map sent with a classification; undefined when no custom outcome applies. */
export function wireOutcomes(rules: Rules): Record<string, string> | undefined {
  const prompts = [...rules].flatMap(([slug, rule]) => rule.prompt === undefined ? [] : [[slug, rule.prompt]]);
  return prompts.length === 0 ? undefined : Object.fromEntries(prompts) as Record<string, string>;
}

const handlerIds = new WeakMap<OutcomeHandler<any>, number>();
let handlerCount = 0;

function handlerId(handler: OutcomeHandler<any>): number {
  let id = handlerIds.get(handler);
  if (id === undefined) {
    id = handlerCount++;
    handlerIds.set(handler, id);
  }
  return id;
}

/**
 * Identifies the rules a verdict was enforced under, by prompt and by the
 * handler that decides it; undefined when there were none.
 */
export async function outcomesHash(rules: Rules): Promise<string | undefined> {
  return rules.size === 0
    ? undefined
    : digest(JSON.stringify(
      [...rules].map(([slug, rule]) => [slug, rule.prompt ?? null, rule.handler === undefined ? null : handlerId(rule.handler)]),
    ));
}

/** Every outcome a verdict triggered: those it lists and its primary one, which a 2.0.0 runtime reports alone. */
export function triggeredOutcomes(result: BlockResult): readonly string[] {
  return [...result.outcomes ?? [], ...result.outcome ? [result.outcome] : []];
}

/**
 * The order handlers run in: a triggered outcome without a handler, declared or
 * not, first, where it blocks before any handler runs, then rules without a
 * prompt, which handle built-in outcomes, then custom outcomes, each as
 * declared. The verdict only selects which triggered.
 */
export function dispatchOrder(rules: Rules, result: BlockResult): readonly string[] {
  const triggered = new Set(triggeredOutcomes(result));
  const handled = [...rules].filter(([slug, rule]) => triggered.has(slug) && rule.handler !== undefined);
  return [
    ...[...triggered].filter((slug) => rules.get(slug)?.handler === undefined),
    ...handled.filter(([, rule]) => rule.prompt === undefined).map(([slug]) => slug),
    ...handled.filter(([, rule]) => rule.prompt !== undefined).map(([slug]) => slug),
  ];
}

/**
 * Enforce one Block-mode verdict. A governance block, or a block that names no
 * outcome, ends the call. Otherwise each triggered outcome's handler runs in
 * dispatch order and the last `next()` is `proceed`. A handler that returns
 * nothing without calling `next()` leaves the block standing.
 */
function replying<TResult>(respond: (content: unknown) => TResult): (content: unknown) => TResult {
  return (content) => {
    if (content === undefined) {
      throw new FirewallMiddlewareError("ctx.respond() needs a reply; return nothing to keep the block");
    }
    return respond(content);
  };
}

export async function runHandlers<TResult>(
  rules: Rules,
  event: Omit<OutcomeContext<TResult>, "outcome">,
  proceed: () => Promise<TResult>,
): Promise<TResult> {
  const { result } = event;
  if (result.action === "allow" || (result.mode ?? "block") !== "block") {
    return proceed();
  }
  const triggered = dispatchOrder(rules, result);
  if (result.governance?.action === "block" || triggered.length === 0) {
    return event.block();
  }
  const run = async (index: number): Promise<TResult> => {
    const outcome = triggered[index];
    if (outcome === undefined) {
      return proceed();
    }
    let continued: Promise<TResult> | undefined;
    let settled = false;
    const next = (...overrides: readonly unknown[]): Promise<TResult> => {
      if (overrides.length > 0) {
        throw new FirewallMiddlewareError("next() takes no overrides in this SDK version");
      }
      if (continued !== undefined) {
        throw new FirewallMiddlewareError(`the ${outcome} handler called next() more than once`);
      }
      if (settled) {
        throw new FirewallMiddlewareError(`the ${outcome} handler called next() after it returned`);
      }
      continued = run(index + 1);
      return continued;
    };
    const handler: OutcomeHandler<TResult> = rules.get(outcome)?.handler ?? ((ctx) => ctx.block());
    let returned: TResult | void;
    try {
      returned = await handler({ ...event, outcome, respond: replying(event.respond) }, next);
    } catch (error) {
      continued?.catch(() => undefined);
      throw error;
    } finally {
      settled = true;
    }
    if (returned !== undefined) {
      continued?.catch(() => undefined);
      return returned;
    }
    return continued ?? event.block();
  };
  return run(0);
}
