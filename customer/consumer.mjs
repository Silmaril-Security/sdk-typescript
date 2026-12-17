import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { Firewall, FirewallBlockedException, HookLabel } from '@silmaril-security/sdk';
const scenario = JSON.parse(readFileSync(process.env.CUSTOMER_SCENARIO, 'utf8'));
const runId = process.env.CUSTOMER_RUN_ID;
const rules = Object.fromEntries((scenario.outcomes ?? []).map(rule => [rule.slug, rule]));
const outcomes = Object.fromEntries(Object.entries(rules).map(([slug, rule]) => [slug, {prompt: rule.prompt, hooks: [HookLabel.TOOL_RESPONSE]}]));
const client = new Firewall({apiKey: process.env.SILMARIL_API_KEY, apiUrl: process.env.SILMARIL_API_URL, mode: 'block', outcomes});
function applyRules(result) {
  const triggered = [...(result.outcomes ?? []), ...(result.outcome ? [result.outcome] : [])];
  if (result.governance?.action === 'block' || triggered.length === 0 || triggered.some(slug => !Object.hasOwn(rules, slug))) return [true, []];
  const handled = [];
  for (const slug of Object.keys(rules).filter(slug => triggered.includes(slug))) {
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
    if (!(error instanceof FirewallBlockedException)) throw error;
    blocked = true; result = error.result;
  }
  // Direct TypeScript classification returns a decision; the customer applies it.
  blocked = blocked || ((result.mode ?? 'block') === 'block' && result.action !== 'allow');
  if (blocked) [blocked, handled] = applyRules(result);
  const summary = `${item.id}.summary.txt`;
  if (!blocked) writeFileSync(summary, 'Search performance improved; settings fixed.\n');
  cases.push({id: item.id, request_id: requestId, action: result.action, blocked, wrote_summary: existsSync(summary), outcomes: result.outcomes?.length ? [...result.outcomes] : null, handled});
}
writeFileSync(process.env.CUSTOMER_RESULT, JSON.stringify({run_id: runId, cases}));
