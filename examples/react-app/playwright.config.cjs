module.exports = {
  testMatch: "*.browser.cjs",
  outputDir: "test-results",
  webServer: { command: "npx vite preview --port 4173", url: "http://localhost:4173" },
  use: { baseURL: "http://localhost:4173", screenshot: "on", trace: "retain-on-failure" },
  projects: [
    { name: "chromium", use: { browserName: "chromium" } },
    { name: "firefox", use: { browserName: "firefox" } },
  ],
};
