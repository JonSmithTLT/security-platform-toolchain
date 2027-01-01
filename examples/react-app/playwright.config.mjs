// Each test in e2e runs in both browsers, against the built app or the page that BASE_URL names.
import process from "node:process";

const address = process.env.BASE_URL;

export default {
  testDir: "e2e",
  use: { baseURL: address ?? "http://127.0.0.1:4173", screenshot: "only-on-failure" },
  webServer: address
    ? undefined
    : { command: "vite preview --port 4173 --strictPort --host 127.0.0.1", url: "http://127.0.0.1:4173" },
  projects: ["chromium", "firefox"].map((name) => ({ name, use: { browserName: name } })),
};
