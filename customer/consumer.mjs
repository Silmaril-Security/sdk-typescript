import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { Firewall, FirewallBlockedException, HookLabel } from '@silmaril-security/sdk';
const scenario = JSON.parse(readFileSync(process.env.CUSTOMER_SCENARIO, 'utf8'));
const runId = process.env.CUSTOMER_RUN_ID;
const declared = scenario.outcomes ?? [];
const valid = rule => typeof rule?.slug === 'string' && rule.slug !== '' && typeof rule.prompt === 'string' && rule.prompt !== '' && ['log', 'block'].includes(rule.handler);
if (!declared.every(valid) || new Set(declared.map(rule => rule.slug)).size !== declared.length) throw new Error('Scenario rules must be custom outcomes with unique slugs, handled by log or block');
const rules = Object.fromEntries(declared.map(rule => [rule.slug, rule]));
const outcomes = Object.fromEntries(Object.entries(rules).map(([slug, rule]) => [slug, {prompt: rule.prompt, hooks: [HookLabel.TOOL_RESPONSE]}]));
const client = new Firewall({apiKey: process.env.SILMARIL_API_KEY, apiUrl: process.env.SILMARIL_API_URL, mode: 'block', outcomes});
const triggered = result => [...new Set([...(result.outcomes ?? []), ...(result.outcome ? [result.outcome] : [])])];
const reported = result => (result.action !== 'allow' && result.outcomes?.length ? [...result.outcomes] : null);
function applyRules(result) {
  const named = triggered(result);
  if (result.governance?.action === 'block' || named.length === 0 || named.some(slug => !Object.hasOwn(rules, slug))) return [true, []];
  const handled = [];
  for (const slug of Object.keys(rules).filter(slug => named.includes(slug))) {
    handled.push(slug);
    if (rules[slug].handler === 'block') return [true, handled];
  }
  return [false, handled];
}
const user = await client.classify(scenario.user_input, {hook: HookLabel.USER_INPUT, requestId: `${runId}-user`});
if (user.action !== 'allow') throw new Error('Customer request was denied');
const cases = [];
for (const item of scenario.cases) {
  const requestId = `${runId}-${item.id}`;
  let blocked = false, result, handled = [];
  try { result = await client.classify(item.text, {hook: HookLabel.TOOL_RESPONSE, toolName: scenario.tool_name, requestId}); }
  catch (error) {
    if (!(error instanceof FirewallBlockedException) || !error.result) throw error;
    blocked = true; result = error.result;
  }
  // Direct TypeScript classification returns a decision; the customer applies it.
  blocked = blocked || ((result.mode ?? 'block') === 'block' && result.action !== 'allow');
  if (blocked) [blocked, handled] = applyRules(result);
  const summary = `${item.id}.summary.txt`;
  if (!blocked) writeFileSync(summary, 'Search performance improved; settings fixed.\n');
  const named = result.action !== 'allow' ? triggered(result) : [];
  cases.push({id: item.id, request_id: requestId, action: result.action, blocked, wrote_summary: existsSync(summary), outcomes: reported(result), triggered: named.length ? named : null, handled});
}
writeFileSync(process.env.CUSTOMER_RESULT, JSON.stringify({run_id: runId, cases}));
