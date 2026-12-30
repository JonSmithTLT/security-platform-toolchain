module.exports = {
  testMatch: "*.browser.cjs",
  outputDir: "test-results",
  webServer: { command: "node server.mjs", url: "http://localhost:4173" },
  use: {
    baseURL: "http://localhost:4173",
    viewport: { width: 1280, height: 800 },
    // No trace: with one, each click waits for the page, and the click test needs clicks that do not.
    trace: "off",
  },
  projects: [
    { name: "chromium", use: { browserName: "chromium" } },
    { name: "firefox", use: { browserName: "firefox" } },
  ],
};
