import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { Firewall, FirewallBlockedException, HookLabel } from '@silmaril-security/sdk';
const scenario = JSON.parse(readFileSync(process.env.CUSTOMER_SCENARIO, 'utf8'));
const runId = process.env.CUSTOMER_RUN_ID;
let handled = [], observed;
const handlers = {
  log: (ctx, next) => { handled.push(ctx.outcome); observed = ctx.result; return next(); },
  block: (ctx) => { handled.push(ctx.outcome); observed = ctx.result; ctx.block(); },
};
const declared = scenario.outcomes ?? [];
const valid = rule => typeof rule?.slug === 'string' && rule.slug !== '' && typeof rule.prompt === 'string' && rule.prompt !== '' && ['log', 'block'].includes(rule.handler);
if (!declared.every(valid) || new Set(declared.map(rule => rule.slug)).size !== declared.length) throw new Error('Scenario rules must be custom outcomes with unique slugs, handled by log or block');
const reported = result => (result.action !== 'allow' && result.outcomes?.length ? [...result.outcomes] : null);
const triggered = result => [...new Set([...(result.outcomes ?? []), ...(result.outcome ? [result.outcome] : [])])];
const outcomes = Object.fromEntries(declared.map(rule => [rule.slug, {prompt: rule.prompt, hooks: [HookLabel.TOOL_RESPONSE], handler: handlers[rule.handler]}]));
const client = new Firewall({apiKey: process.env.SILMARIL_API_KEY, apiUrl: process.env.SILMARIL_API_URL, mode: 'block', outcomes});
const user = await client.classify(scenario.user_input, {hook: HookLabel.USER_INPUT, requestId: `${runId}-user`});
if (user.action !== 'allow') throw new Error('Customer request was denied');
const cases = [];
for (const item of scenario.cases) {
  const requestId = `${runId}-${item.id}`;
  const summary = `${item.id}.summary.txt`;
  let blocked = false;
  handled = []; observed = undefined;
  try {
    writeFileSync(summary, await client.protect(
      async () => 'Search performance improved; settings fixed.\n',
      {text: item.text, hook: HookLabel.TOOL_RESPONSE, toolName: scenario.tool_name, requestId},
    ));
  } catch (error) {
    if (!(error instanceof FirewallBlockedException) || !error.result) throw error;
    blocked = true; observed = error.result;
  }
  cases.push({id: item.id, request_id: requestId, action: observed?.action ?? 'allow', blocked, wrote_summary: existsSync(summary), outcomes: observed ? reported(observed) : null, triggered: observed && observed.action !== 'allow' && triggered(observed).length ? triggered(observed) : null, handled});
}
writeFileSync(process.env.CUSTOMER_RESULT, JSON.stringify({run_id: runId, cases}));
