import js from "@eslint/js";
import prettier from "eslint-config-prettier";
import a11y from "eslint-plugin-jsx-a11y";
import react from "eslint-plugin-react";
import hooks from "eslint-plugin-react-hooks";
import refresh from "eslint-plugin-react-refresh";
import ts from "typescript-eslint";

export default ts.config(
  { ignores: ["dist", "test-results", "**/*.cjs"] },
  js.configs.recommended,
  ts.configs.recommended,
  react.configs.flat.recommended,
  react.configs.flat["jsx-runtime"],
  hooks.configs.flat.recommended,
  refresh.configs.vite,
  a11y.flatConfigs.recommended,
  prettier,
  { files: ["server.mjs"], languageOptions: { globals: { URL: false, console: false, process: false } } },
  { settings: { react: { version: "detect" } } },
);
