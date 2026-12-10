// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

import { FirewallMiddlewareError } from "./exceptions.js";
import { RESERVED_OUTCOMES, SECURITY_OUTCOMES } from "./outcomes.js";
import { HookLabel } from "./hooks.js";
import { digest } from "./verdicts.js";
import type { BlockResult, OutcomeContext, OutcomeHandler, Outcomes } from "./types.js";

const SLUG = /^[a-z][a-z0-9_]{0,63}$/;
const LONE_SURROGATE = /\p{Cs}/u;
const HOOKS = new Set<string>(Object.values(HookLabel).filter((hook) => hook !== HookLabel.UNKNOWN));
const SECURITY = new Set<string>(SECURITY_OUTCOMES);
const RESERVED = new Set<string>(RESERVED_OUTCOMES);

interface Rule {
  readonly prompt?: string;
  readonly hooks?: ReadonlySet<HookLabel>;
  readonly handler?: OutcomeHandler<any>;
}

/** Rules by slug, in declaration order. */
export type Rules = ReadonlyMap<string, Rule>;

/** A copy of outcome rules that later changes to the caller's objects cannot reach. */
export function snapshotOutcomes<TResult>(outcomes: Outcomes<TResult> | undefined): Outcomes<TResult> | undefined {
  if (outcomes === undefined) return undefined;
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
  return options.outcomes === undefined ? options : { ...options, outcomes: snapshotOutcomes(options.outcomes) };
}

/** Merge outcome layers in order: a later layer adds rules and replaces a slug it repeats, in place. */
export function mergeOutcomes(...layers: readonly (Outcomes<any> | undefined)[]): Rules {
  const rules = new Map<string, Rule>();
  for (const layer of layers) {
    for (const [slug, declared] of Object.entries(layer ?? {})) {
      if (typeof declared !== "string" && (typeof declared !== "object" || declared === null || Array.isArray(declared))) {
        throw new Error(`Firewall: outcome ${JSON.stringify(slug)} must be a prompt string or a rule object`);
      }
      rules.set(slug, validRule(slug, typeof declared === "string" ? { prompt: declared } : declared));
    }
  }
  return rules;
}

function validRule(slug: string, { prompt, hooks, handler }: Exclude<Outcomes<any>[string], string>): Rule {
  if (SECURITY.has(slug)) {
    if (prompt !== undefined) {
      throw new Error(`Firewall: built-in outcome ${slug} takes no prompt`);
    }
  } else if (!SLUG.test(slug) || RESERVED.has(slug)) {
    throw new Error(`Firewall: ${JSON.stringify(slug)} is not a usable custom outcome slug`);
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
  return new Map(
    [...rules].filter(([, rule]) => rule.hooks === undefined || (hook !== undefined && rule.hooks.has(hook))),
  );
}

/** The flat `{ slug: prompt }` map sent with a classification; undefined when no custom outcome applies. */
export function wireOutcomes(rules: Rules): Record<string, string> | undefined {
  const prompts = [...rules].flatMap(([slug, rule]) => rule.prompt === undefined ? [] : [[slug, rule.prompt]]);
  return prompts.length === 0 ? undefined : Object.fromEntries(prompts) as Record<string, string>;
}

/**
 * Identifies the rules a verdict was enforced under, by prompt and by whether a
 * handler decides it; undefined when there were none.
 */
export async function outcomesHash(rules: Rules): Promise<string | undefined> {
  return rules.size === 0
    ? undefined
    : digest(JSON.stringify(
      [...rules].map(([slug, rule]) => [slug, rule.prompt ?? null, rule.handler !== undefined]),
    ));
}

/** Every outcome a verdict triggered. A 2.0.0 runtime reports only the primary one. */
export function triggeredOutcomes(result: BlockResult): readonly string[] {
  return result.outcomes ?? (result.outcome === undefined ? [] : [result.outcome]);
}

/**
 * The order handlers run in: built-in security outcomes, then custom outcomes
 * as declared. The verdict only selects which triggered; an outcome no rule
 * declares runs last, where it blocks.
 */
export function dispatchOrder(rules: Rules, result: BlockResult): readonly string[] {
  const triggered = new Set(triggeredOutcomes(result));
  const builtIn = SECURITY_OUTCOMES.filter((slug) => triggered.has(slug));
  const declared = [...rules.keys()].filter((slug) => triggered.has(slug) && !SECURITY.has(slug));
  const undeclared = [...triggered].filter((slug) => !SECURITY.has(slug) && !rules.has(slug));
  return [...builtIn, ...declared, ...undeclared];
}

/**
 * Enforce one Block-mode verdict. A governance block, or a block that names no
 * outcome, ends the call. Otherwise each triggered outcome's handler runs in
 * dispatch order and the last `next()` is `proceed`. A handler that returns
 * nothing without calling `next()` leaves the block standing.
 */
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
      returned = await handler({ ...event, outcome }, next);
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
