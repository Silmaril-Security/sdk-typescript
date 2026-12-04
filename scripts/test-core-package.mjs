// Exercises the installed core package with only its own dependencies, so it can
// run on the declared minimum Node version without the development providers.
import assert from "node:assert/strict";
import { createRequire } from "node:module";

import { Firewall as EsmFirewall, HookLabel as EsmHookLabel } from "@silmaril-security/sdk";

const require = createRequire(import.meta.url);
const { Firewall: CjsFirewall, HookLabel: CjsHookLabel } = require("@silmaril-security/sdk");

const ORIGINAL_FETCH = globalThis.fetch;
const ALLOW = {
  action: "allow", source: null, confidence: null, severity: null,
  outcome: null, governance: null, model_id: null,
};

async function verify(name, Firewall, HookLabel) {
  const urls = [];
  globalThis.fetch = async (url) => {
    urls.push(String(url));
    return new Response(JSON.stringify({ results: [ALLOW] }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
  const firewall = new Firewall({
    apiKey: "package-test",
    apiUrl: "http://package.test.invalid:8080/gateway/classify?stage=canary",
  });

  const decision = await firewall.classify("core package check", { hook: HookLabel.USER_INPUT });
  assert.equal(decision.action, "allow", name);
  const answer = await firewall.protect(async () => "answer", {
    text: "core package protect check",
    output: (value) => value,
  });
  assert.equal(answer, "answer", name);
  assert.equal(urls.length, 3, name);
  assert.ok(
    urls.every((url) => url === "http://package.test.invalid:8080/gateway/v2/classify?stage=canary"),
    `${name}: ${urls.join(", ")}`,
  );

  const reason = new Error(`${name} caller stopped`);
  await assert.rejects(
    firewall.protect(async () => "never", { text: "cancelled", signal: AbortSignal.abort(reason) }),
    (error) => error === reason,
  );
  assert.equal(urls.length, 3, `${name}: a cancelled call must send nothing`);

  for (const apiUrl of ["ftp://package.test.invalid/classify", "https://package.test.invalid:0/classify"]) {
    assert.throws(
      () => new Firewall({ apiKey: "package-test", apiUrl }),
      /apiUrl must be an absolute HTTP or HTTPS URL/,
      `${name}: ${apiUrl}`,
    );
  }
}

try {
  await verify("ESM", EsmFirewall, EsmHookLabel);
  await verify("CJS", CjsFirewall, CjsHookLabel);
  console.log(`Core package checks passed for ESM and CJS on Node ${process.versions.node}`);
} finally {
  globalThis.fetch = ORIGINAL_FETCH;
}
