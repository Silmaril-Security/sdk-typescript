import js from "@eslint/js";
import tsPlugin from "@typescript-eslint/eslint-plugin";
import tsParser from "@typescript-eslint/parser";
import { defineConfig, globalIgnores } from "eslint/config";
import globals from "globals";

export default defineConfig([
  globalIgnores([
    "dist",
    "**/*.cjs",
    "tsup.config.ts",
    "vitest.config.ts",
    "test/ai7-contract/middleware-v4.ts",
  ]),
  {
    files: ["**/*.{ts,mjs}"],
    extends: [js.configs.recommended, tsPlugin.configs["flat/recommended"]],
    languageOptions: {
      parser: tsParser,
      ecmaVersion: 2022,
      sourceType: "module",
      globals: globals.node,
      parserOptions: {
        project: "./tsconfig.json",
        tsconfigRootDir: import.meta.dirname,
      },
    },
    linterOptions: {
      reportUnusedDisableDirectives: "off",
    },
    rules: {
      "@typescript-eslint/consistent-type-definitions": ["error", "interface"],
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "@typescript-eslint/no-explicit-any": "off",
      "prefer-const": "error",
    },
  },
  {
    files: ["test/ai7-contract/*.mjs", "test/ai-v3-contract/*.mjs"],
    languageOptions: {
      parserOptions: { project: null },
    },
  },
]);
