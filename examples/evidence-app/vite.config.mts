import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";
import { api } from "./server.mjs";

export default defineConfig({
  plugins: [
    react(),
    // The live page gets the sample data from the same code as the finished one.
    { name: "sample-data", configureServer: (server) => void server.middlewares.use(api) },
  ],
  // The server puts a new value in place of this into each answer.
  html: { cspNonce: "__NONCE__" },
  // The licenses of everything in the finished site. ELK's and the MIT license ask for that.
  build: { license: { fileName: "licenses.txt" } },
  test: { include: ["src/*.test.ts"] },
});
