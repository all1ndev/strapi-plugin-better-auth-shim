'use strict';

/**
 * Boots a Strapi app for the API tests, in this process, on a fresh database: SQLite, or Postgres
 * or MySQL with `DATABASE_CLIENT` and the `DATABASE_*` connection (a database per run).
 *
 * Usage: node scripts/start-app.cjs <appDir> <port>, with an IPC channel (`fork`/`spawn` with
 * 'ipc'). It sends `{ type: 'ready' }` once listening, then answers `{ id, action, args }`
 * messages with `{ id, result }` or `{ id, error }`: the tests' window into the server, without
 * an HTTP route in the app.
 *
 * No email leaves the server, and GitHub's and Apple's OAuth endpoints answer from here, so the
 * social sign-ins run through the real code.
 */
const { generateKeyPairSync } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const [appArg, portArg] = process.argv.slice(2);

if (!appArg || !portArg || !process.send) {
  console.error('Usage: node scripts/start-app.cjs <appDir> <port> (with an IPC channel)');
  process.exit(2);
}

const appDir = path.resolve(appArg);
const requireFromApp = (id) => require(require.resolve(id, { paths: [appDir] }));
const jwt = requireFromApp('jsonwebtoken');

process.env.HOST = '127.0.0.1';
process.env.PORT = portArg;
process.env.NODE_ENV = process.env.NODE_ENV || 'test';
process.env.STRAPI_TELEMETRY_DISABLED = 'true';

/* ---------------------------------------------------------------------------------------------- *
 * A fresh database per run: a SQLite file, or a Postgres/MySQL database named after the port
 * ---------------------------------------------------------------------------------------------- */

const client = process.env.DATABASE_CLIENT || 'sqlite';
const databaseName = `shim_test_${portArg}`;

const adminConnection = () =>
  requireFromApp('knex')({
    client: client === 'postgres' ? 'pg' : 'mysql2',
    connection: {
      host: process.env.DATABASE_HOST || '127.0.0.1',
      port: Number(process.env.DATABASE_PORT || (client === 'postgres' ? 5432 : 3306)),
      user: process.env.DATABASE_USERNAME || 'strapi',
      password: process.env.DATABASE_PASSWORD || 'strapi',
      database: client === 'postgres' ? 'postgres' : undefined,
      // As in apps/test-app/config/database.js
      ...(client === 'mysql' ? { allowPublicKeyRetrieval: true } : {}),
    },
  });

const dropDatabase = async (knex) =>
  knex.raw(
    client === 'postgres'
      ? `DROP DATABASE IF EXISTS "${databaseName}" WITH (FORCE)`
      : `DROP DATABASE IF EXISTS \`${databaseName}\``
  );

const createDatabase = async () => {
  if (client === 'sqlite') {
    process.env.DATABASE_FILENAME = `.tmp/test-${portArg}.db`;
    fs.rmSync(path.join(appDir, process.env.DATABASE_FILENAME), { force: true });
    return;
  }

  const knex = adminConnection();
  try {
    await dropDatabase(knex);
    await knex.raw(
      client === 'postgres'
        ? `CREATE DATABASE "${databaseName}"`
        : `CREATE DATABASE \`${databaseName}\``
    );
  } finally {
    await knex.destroy();
  }
  process.env.DATABASE_NAME = databaseName;
};

const removeDatabase = async () => {
  if (client === 'sqlite') {
    fs.rmSync(path.join(appDir, process.env.DATABASE_FILENAME), { force: true });
    return;
  }

  const knex = adminConnection();
  try {
    await dropDatabase(knex);
  } finally {
    await knex.destroy();
  }
};

/* ---------------------------------------------------------------------------------------------- *
 * Fake providers
 * ---------------------------------------------------------------------------------------------- */

const GITHUB = {
  token: 'https://github.com/login/oauth/access_token',
  user: 'https://api.github.com/user',
  emails: 'https://api.github.com/user/emails',
};
const APPLE = {
  token: 'https://appleid.apple.com/auth/token',
  keys: 'https://appleid.apple.com/auth/keys',
};

const appleKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
const appleKid = 'test-apple-key';
const appleTokenRequests = [];
let appleIdentity = null;
const sentEmails = [];

const json = (body) =>
  new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });

const originalFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = String(input instanceof Request ? input.url : input).split('?')[0];

  if (url === GITHUB.token) {
    return json({ access_token: 'github-access-token', token_type: 'bearer', scope: 'user' });
  }
  if (url === GITHUB.user) {
    return json({ login: 'octocat', email: null });
  }
  if (url === GITHUB.emails) {
    return json([{ email: 'octocat@example.com', primary: true, verified: true }]);
  }
  if (url === APPLE.keys) {
    const jwk = appleKey.publicKey.export({ format: 'jwk' });
    return json({ keys: [{ ...jwk, kid: appleKid, alg: 'RS256', use: 'sig' }] });
  }
  if (url === APPLE.token) {
    const form = Object.fromEntries(new URLSearchParams(String(init.body)));
    appleTokenRequests.push(form);
    const idToken = jwt.sign(
      { email: appleIdentity.email, email_verified: 'true', nonce: appleIdentity.nonce },
      appleKey.privateKey,
      {
        algorithm: 'RS256',
        keyid: appleKid,
        issuer: 'https://appleid.apple.com',
        audience: form.client_id,
        subject: '001234.apple-user',
        expiresIn: '5m',
      }
    );
    return json({ access_token: 'apple-access-token', id_token: idToken, token_type: 'Bearer' });
  }

  return originalFetch(input, init);
};

/* ---------------------------------------------------------------------------------------------- *
 * Test actions
 * ---------------------------------------------------------------------------------------------- */

const createActions = (strapi) => {
  const store = (key) => strapi.store({ type: 'plugin', name: 'users-permissions', key });
  const roleId = async (type) =>
    (await strapi.db.query('plugin::users-permissions.role').findOne({ where: { type } })).id;

  return {
    queryDb: ({ uid, method, params }) => strapi.db.query(uid)[method](params),

    createUser: async ({ role = 'authenticated', confirmed = true, ...user }) =>
      strapi
        .plugin('users-permissions')
        .service('user')
        .add({ ...user, provider: 'local', confirmed, role: await roleId(role) }),

    createEntry: ({ uid, data }) => strapi.documents(uid).create({ data }),

    /** Gives a U&P role content API actions (`api::article.article.find`). */
    enableActions: async ({ role, actions }) => {
      const id = await roleId(role);
      for (const action of actions) {
        await strapi
          .query('plugin::users-permissions.permission')
          .create({ data: { action, role: id } });
      }
    },

    getProviders: () => store('grant').get(),

    setProvider: async ({ name, values }) => {
      const grant = await store('grant').get();
      grant[name] = { ...grant[name], ...values };
      await store('grant').set({ value: grant });
    },

    setAdvanced: async (values) => {
      const advanced = await store('advanced').get();
      await store('advanced').set({ value: { ...advanced, ...values } });
    },

    sentEmails: () => sentEmails,

    setAppleIdentity: (identity) => {
      appleIdentity = identity;
    },

    appleTokenRequests: () => appleTokenRequests,
  };
};

(async () => {
  await createDatabase();

  const { createStrapi } = requireFromApp('@strapi/strapi');

  const app = await createStrapi({
    appDir,
    distDir: appDir,
    autoReload: false,
    serveAdminPanel: false,
  }).load();

  app.plugin('email').service('email').send = async (message) => {
    sentEmails.push(message);
  };

  const actions = createActions(app);

  process.on('message', async ({ id, action, args }) => {
    try {
      if (!actions[action]) {
        throw new Error(`Unknown action ${action}`);
      }
      const result = await actions[action](args ?? {});
      process.send({
        id,
        result: result === undefined ? null : JSON.parse(JSON.stringify(result)),
      });
    } catch (error) {
      process.send({ id, error: error instanceof Error ? error.message : String(error) });
    }
  });

  await app.listen();
  process.send({ type: 'ready' });

  process.on('disconnect', async () => {
    await app.destroy();
    await removeDatabase().catch(() => {
      // Best effort: the process exits either way
    });
    process.exit(0);
  });
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
