import { createRequire } from "node:module";
import path from "node:path";
import { defineConfig, globalIgnores } from "eslint/config";
import globals from "globals";
import tseslint from "typescript-eslint";

const require = createRequire(import.meta.url);
const sonarjsRoot = path.dirname(
  require.resolve("eslint-plugin-sonarjs/package.json"),
);
const { rule: cognitiveComplexity } = require(
  path.join(sonarjsRoot, "cjs/S3776/index.js"),
);
const sonarjs = { rules: { "cognitive-complexity": cognitiveComplexity } };

export default defineConfig([
  globalIgnores([
    "**/node_modules/",
    "**/dist/",
    "**/build/",
    "**/coverage/",
    "cli/target/",
  ]),
  {
    files: ["**/*.{js,mjs,ts}"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      globals: globals.nodeBuiltin,
    },
    plugins: { sonarjs },
    rules: {
      "no-unused-vars": ["error", { args: "none", caughtErrors: "none" }],
      "no-dupe-keys": "error",
      "no-dupe-args": "error",
      "no-const-assign": "error",
      "no-self-assign": "error",
      "no-unreachable": "error",
      "valid-typeof": "error",
      "max-depth": ["warn", { max: 4 }],
      "max-lines-per-function": [
        "warn",
        { max: 100, skipBlankLines: true, skipComments: true },
      ],
      "max-params": ["warn", { max: 4, countThis: "except-void" }],
      "sonarjs/cognitive-complexity": ["warn", 20],
    },
  },
  {
    files: ["**/*.{js,mjs}"],
    rules: { "no-undef": "error" },
  },
  {
    files: ["**/*.ts"],
    languageOptions: { parser: tseslint.parser },
    plugins: { "@typescript-eslint": tseslint.plugin },
    rules: {
      "no-unused-vars": "off",
      "@typescript-eslint/no-unused-vars": [
        "error",
        { args: "none", caughtErrors: "none" },
      ],
    },
  },
  {
    files: ["**/*.test.ts", "**/*.spec.ts", "**/test/**/*.ts"],
    rules: {
      "max-depth": ["warn", { max: 5 }],
      "max-lines-per-function": "off",
      "max-params": ["warn", { max: 5, countThis: "except-void" }],
      "sonarjs/cognitive-complexity": ["warn", 35],
    },
  },
]);
