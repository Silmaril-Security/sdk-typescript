import assert from "node:assert/strict";
import { createRequire } from "node:module";

import {
  Firewall as EsmFirewall,
  FirewallBlockedException as EsmFirewallBlockedException,
  ReviewCompatibilityError as EsmReviewCompatibilityError,
} from "@silmaril-security/sdk";
import { createDeepAgentsMiddleware as createEsmDeepAgentsMiddleware } from
  "@silmaril-security/sdk/adapters/deepagents";
import { createLangChainHandler as createEsmLangChainHandler } from
  "@silmaril-security/sdk/adapters/langchain";
import { createMiddleware as createEsmVercelMiddleware } from
  "@silmaril-security/sdk/adapters/vercel";
import { createMiddlewareV4 as createEsmVercelMiddlewareV4 } from
  "@silmaril-security/sdk/adapters/vercel-v4";

const require = createRequire(import.meta.url);
const {
  Firewall: CjsFirewall,
  FirewallBlockedException: CjsFirewallBlockedException,
  ReviewCompatibilityError: CjsReviewCompatibilityError,
} = require("@silmaril-security/sdk");
const { createDeepAgentsMiddleware: createCjsDeepAgentsMiddleware } = require(
  "@silmaril-security/sdk/adapters/deepagents",
);
const { createLangChainHandler: createCjsLangChainHandler } = require(
  "@silmaril-security/sdk/adapters/langchain",
);
const { createMiddleware: createCjsVercelMiddleware } = require(
  "@silmaril-security/sdk/adapters/vercel",
);
const { createMiddlewareV4: createCjsVercelMiddlewareV4 } = require(
  "@silmaril-security/sdk/adapters/vercel-v4",
);

const ORIGINAL_FETCH = globalThis.fetch;
const API_URL = "https://package.test.invalid/classify";
const ALLOW = {
  action: "allow",
  source: null,
  confidence: null,
  severity: null,
  outcome: null,
  governance: null,
  model_id: null,
};

function response(body) {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

function captureClassifyError(firewall) {
  const classify = firewall.classify.bind(firewall);
  let captured;
  firewall.classify = async (...args) => {
    try {
      return await classify(...args);
    } catch (error) {
      captured = error;
      throw error;
    }
  };
  return () => captured;
}

async function verifyLangChainCompatibility(suite) {
  let fetchCalls = 0;
  globalThis.fetch = async () => {
    fetchCalls += 1;
    return response({ results: [ALLOW], review: "standard" });
  };
  const firewall = new suite.Firewall({
    apiKey: "package-test",
    apiUrl: API_URL,
    review: "deep",
  });
  const capturedError = captureClassifyError(firewall);
  const loggerCalls = [];
  const handler = await suite.createLangChainHandler(firewall, {
    failOpen: true,
    logger: (...args) => loggerCalls.push(args),
  });

  const propagated = await handler.handleLLMStart(
    {},
    ["package review test"],
    `${suite.name}-langchain`,
  ).then(() => undefined, (error) => error);

  assert.ok(propagated instanceof suite.ReviewCompatibilityError);
  assert.strictEqual(propagated, capturedError());
  assert.equal(fetchCalls, 1);
  assert.equal(loggerCalls.length, 0);
}

async function verifyDeepAgentsCompatibility(suite) {
  let fetchCalls = 0;
  globalThis.fetch = async () => {
    fetchCalls += 1;
    return response({ results: [ALLOW] });
  };
  const firewall = new suite.Firewall({
    apiKey: "package-test",
    apiUrl: API_URL,
    review: "deep",
  });
  const capturedError = captureClassifyError(firewall);
  const middleware = suite.createDeepAgentsMiddleware(firewall, {
    failOpen: true,
  });
  let handlerCalls = 0;

  const propagated = await middleware.wrapToolCall(
    {
      toolCall: { id: "package-call", name: "search", args: { query: "safe" } },
      state: { messages: [] },
      runtime: {},
    },
    async () => {
      handlerCalls += 1;
      return "unreachable";
    },
  ).then(() => undefined, (error) => error);

  assert.ok(propagated instanceof suite.ReviewCompatibilityError);
  assert.strictEqual(propagated, capturedError());
  assert.equal(fetchCalls, 1);
  assert.equal(handlerCalls, 0);
}

async function verifyUnrelatedErrorsFailOpen(suite) {
  const langChainError = new Error(`${suite.name} unrelated LangChain error`);
  const langChainFirewall = new suite.Firewall({
    apiKey: "package-test",
    apiUrl: API_URL,
  });
  langChainFirewall.classify = async () => {
    throw langChainError;
  };
  const loggerCalls = [];
  const langChainHandler = await suite.createLangChainHandler(langChainFirewall, {
    failOpen: true,
    logger: (...args) => loggerCalls.push(args),
  });

  await langChainHandler.handleLLMStart({}, ["safe"], `${suite.name}-ordinary`);
  assert.equal(loggerCalls.length, 1);
  assert.strictEqual(loggerCalls[0][1], langChainError);

  const deepAgentsError = new Error(`${suite.name} unrelated Deep Agents error`);
  const deepAgentsFirewall = new suite.Firewall({
    apiKey: "package-test",
    apiUrl: API_URL,
  });
  deepAgentsFirewall.classify = async () => {
    throw deepAgentsError;
  };
  const middleware = suite.createDeepAgentsMiddleware(deepAgentsFirewall, {
    failOpen: true,
  });
  let handlerCalls = 0;
  const result = await middleware.wrapToolCall(
    {
      toolCall: { id: "ordinary-call", name: "search", args: { query: "safe" } },
      state: { messages: [] },
      runtime: {},
    },
    async () => {
      handlerCalls += 1;
      return "safe result";
    },
  );

  assert.equal(result, "safe result");
  assert.equal(handlerCalls, 1);
}

async function verifyBlockedException(suite) {
  globalThis.fetch = async () => response({
    results: [{ ...ALLOW, action: "block", source: "governance" }],
  });
  const firewall = new suite.Firewall({ apiKey: "package-test", apiUrl: API_URL });
  for (const createMiddleware of [suite.createVercelMiddleware, suite.createVercelMiddlewareV4]) {
    const middleware = createMiddleware(firewall, { scanOutput: false });
    await assert.rejects(
      middleware.wrapGenerate({
        params: { prompt: [{ role: "user", content: "Complete the protected operation." }] },
        doGenerate: () => assert.fail("The block should prevent generation"),
      }),
      suite.FirewallBlockedException,
    );
  }
}

async function runSuite(suite) {
  await verifyBlockedException(suite);
  await verifyLangChainCompatibility(suite);
  await verifyDeepAgentsCompatibility(suite);
  await verifyUnrelatedErrorsFailOpen(suite);
}

try {
  assert.equal(typeof createEsmVercelMiddleware, "function");
  assert.equal(typeof createCjsVercelMiddleware, "function");
  assert.equal(typeof createEsmVercelMiddlewareV4, "function");
  assert.equal(typeof createCjsVercelMiddlewareV4, "function");
  await runSuite({
    name: "ESM",
    Firewall: EsmFirewall,
    FirewallBlockedException: EsmFirewallBlockedException,
    createVercelMiddleware: createEsmVercelMiddleware,
    createVercelMiddlewareV4: createEsmVercelMiddlewareV4,
    ReviewCompatibilityError: EsmReviewCompatibilityError,
    createLangChainHandler: createEsmLangChainHandler,
    createDeepAgentsMiddleware: createEsmDeepAgentsMiddleware,
  });
  await runSuite({
    name: "CJS",
    Firewall: CjsFirewall,
    FirewallBlockedException: CjsFirewallBlockedException,
    createVercelMiddleware: createCjsVercelMiddleware,
    createVercelMiddlewareV4: createCjsVercelMiddlewareV4,
    ReviewCompatibilityError: CjsReviewCompatibilityError,
    createLangChainHandler: createCjsLangChainHandler,
    createDeepAgentsMiddleware: createCjsDeepAgentsMiddleware,
  });
  console.log("Built-package review compatibility checks passed for ESM and CJS");
} finally {
  globalThis.fetch = ORIGINAL_FETCH;
}
