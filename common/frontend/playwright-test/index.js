// Hand over to the Playwright that is running: two copies in one run don't work.
const module_ = require('node:module');
const path = require('node:path');
function running() {
  // Not require.cache: settings in TypeScript come here without one.
  const part = path.sep + path.join('node_modules', 'playwright') + path.sep;
  for (const file of Object.keys(module_._cache)) {
    const at = file.lastIndexOf(part);
    if (at >= 0) return file.slice(0, at + part.length) + 'test.js';
  }
  return 'playwright/test';
}
module.exports = require(running());
