'use strict';

/**
 * Loads the built plugin the way Strapi does: `require()` of the `strapi-server` export, from
 * CommonJS, in plain Node. Unit tests run through Vite and would miss a broken ESM-only build.
 *
 * Checks that the entry loads (`require(esm)`, so no top-level `await`), that it is the plugin
 * factory, and that it shares the host's `@strapi/utils`: an ESM copy would break Strapi's
 * `instanceof` checks on the errors the shim throws.
 */
const assert = require('node:assert/strict');

const pkg = require('../package.json');
const entry = require(`${pkg.name}/strapi-server`);
const utils = require('@strapi/utils');

assert.equal(entry.__esModule, true, 'strapi-server should be an ES module');
assert.equal(typeof entry.default, 'function', 'strapi-server should export the plugin factory');

const plugin = entry.default();
for (const key of ['register', 'bootstrap', 'config', 'controllers', 'routes', 'middlewares']) {
  assert.ok(plugin[key], `plugin.${key} is missing`);
}

const { errors } = require('../dist/server/strapi.js');
assert.equal(errors, utils.errors, 'the plugin loaded a second copy of @strapi/utils');

console.log(`${pkg.name}/strapi-server loads from CommonJS`);
