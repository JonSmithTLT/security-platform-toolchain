// Run with the frontend image: docs/images/frontend.md
module.exports = {
  testMatch: "**/*.browser.cjs", // Vitest runs *.test.* and *.spec.*
  outputDir: "results",
  reporter: [["list"], ["html", { outputFolder: "report", open: "never" }]],
  use: { screenshot: "on", trace: "retain-on-failure" },
  projects: [
    { name: "chromium", use: { browserName: "chromium" } },
    { name: "firefox", use: { browserName: "firefox" } },
  ],
};
