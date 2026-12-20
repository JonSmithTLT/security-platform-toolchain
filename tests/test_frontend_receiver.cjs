const assert = require("node:assert/strict");
const { test } = require("node:test");
const { checkInstallHooks, checkNpmResult } = require("../examples/frontend-build/build.cjs");
const { checkLookup, controls } = require("../examples/frontend-build/browser.cjs");

test("project install hooks need review even when npm would silently skip them", () => {
  const fixture = require("../requirements/frontend/package.json");
  checkInstallHooks(fixture);
  for (const hook of ["preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare"]) {
    const scripts = { ...fixture.scripts, [hook]: "node setup.js" };
    assert.throws(() => checkInstallHooks({ scripts }), /unreviewed_install_hook/);
  }
});

test("a real install miss is distinct from the intentional React miss and other failures", () => {
  const react = { status: 1, stderr: "npm error code ENOTCACHED\nrequest for react-19.0.0.tgz" };
  const other = { status: 1, stderr: "npm error code ENOTCACHED\nrequest for vite-8.0.0.tgz" };
  const broken = { status: 1, stderr: "npm error code EINTEGRITY" };
  checkNpmResult("cache_control", react);
  for (const result of [other, broken, { status: 0, stderr: "" }]) {
    assert.throws(() => checkNpmResult("cache_control", result), /cache_control_failed/);
  }
  for (const result of [react, other]) {
    assert.throws(() => checkNpmResult("install", result), /missing_cached_package/);
  }
  assert.throws(() => checkNpmResult("install", broken), /install_failed/);
  checkNpmResult("install", { status: 0, stderr: "" });
});

test("the HTTP error control would pass Gauge validation if the app ignored status", async () => {
  const { validate } = await import("../examples/frontend-build/choice.mjs");
  assert.deepEqual(controls.failed, { status: 503, path: "current/gauge.json" });
  const gauge = require("../examples/frontend-build/public/gauge.json");
  assert.equal(validate("gauge", gauge), gauge);
});

test("each lookup needs its own completed response and the expected HTTP status", async () => {
  function lookup(status, fault) {
    const request = { response: async () => ({ status: () => status }) };
    const page = {
      async waitForEvent(event, matches) {
        assert.equal(event, "requestfinished");
        assert.equal(matches({ ...request }), false);
        assert.equal(matches(request), true);
        if (status === null) throw new Error("timeout");
        return request;
      },
    };
    return checkLookup(page, request, fault);
  }
  for (const fault of [undefined, "stale", "blank"]) {
    await lookup(200, fault);
    await assert.rejects(lookup(503, fault), /wrong_lookup_status/);
  }
  await lookup(503, "failed");
  await assert.rejects(lookup(200, "failed"), /wrong_lookup_status/);
  await assert.rejects(lookup(null), /incomplete_lookup/);
});
