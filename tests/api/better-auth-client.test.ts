/**
 * The real `better-auth/client` against the shim, in Bearer mode and in cookie mode (a browser
 * on a trusted origin). Configured as a frontend would be: `basePath` is the only difference with the upstream
 * end-users plugin, which serves `/api/auth`. Users & Permissions runs in its default JWT mode:
 * the shim doesn't depend on it.
 */
import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import { createAuthClient } from 'better-auth/client';
import { usernameClient } from 'better-auth/client/plugins';

import { parseSetCookie } from './helpers/cookies';
import { must } from './helpers/expect';
import { startTestApp, type TestApp } from './helpers/test-app';

let app: TestApp;

const APP_ORIGIN = 'http://app.test';

/**
 * A browser on `origin`, for cookie mode: it keeps the cookies the server sets and sends them
 * back, with the `Origin` header a browser adds to cross-origin requests.
 */
const createBrowser = (origin = APP_ORIGIN) => {
  const cookies = new Map<string, string>();

  const browserFetch = async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    headers.set('origin', origin);
    if (cookies.size > 0) {
      headers.set('cookie', [...cookies].map(([name, value]) => `${name}=${value}`).join('; '));
    }

    const res = await fetch(input, { ...init, headers, redirect: 'manual' });

    for (const cookie of res.headers.getSetCookie()) {
      const { name, value, deleted } = parseSetCookie(cookie);
      if (deleted) {
        cookies.delete(name);
      } else {
        cookies.set(name, value);
      }
    }

    return res;
  };

  const client = createAuthClient({
    baseURL: app.baseUrl,
    basePath: '/api/better-auth',
    fetchOptions: { customFetchImpl: browserFetch },
  });

  return { client, fetch: browserFetch, cookies };
};

const createClient = () => {
  let token: string | null = null;

  const client = createAuthClient({
    baseURL: app.baseUrl,
    basePath: '/api/better-auth',
    plugins: [usernameClient()],
    fetchOptions: {
      auth: { type: 'Bearer', token: () => token ?? undefined },
      onSuccess(context) {
        const issued = context.response.headers.get('set-auth-token');
        if (issued !== null && issued !== '') {
          token = issued;
        }
      },
    },
  });

  return { client, token: () => token };
};

beforeAll(async () => {
  app = await startTestApp({ env: { SHIM_RATE_LIMIT: 'false', TRUSTED_ORIGINS: APP_ORIGIN } });

  await app.control('createEntry', { uid: 'api::article.article', data: { title: 'Hello' } });
  await app.control('enableActions', {
    role: 'authenticated',
    actions: ['api::article.article.find'],
  });
});

afterAll(async () => {
  // Unset when the app failed to start
  await (app as TestApp | undefined)?.stop();
});

describe('better-auth/client in Bearer mode', () => {
  const credentials = { name: 'Frank', email: 'frank@example.com', password: 'Frank1234' };

  test('signUp.email, getSession and the content API', async () => {
    const { client, token } = createClient();

    const signUp = await client.signUp.email(credentials);
    expect(signUp.error).toBeNull();
    expect(signUp.data?.user.email).toBe(credentials.email);
    expect(token()).toBe(signUp.data?.token);

    const session = await client.getSession();
    expect(session.error).toBeNull();
    expect(session.data?.user.id).toBe(signUp.data?.user.id);
    expect(session.data?.session.userId).toBe(signUp.data?.user.id);

    const articles = await app.request('/api/articles', { token: must(token(), 'session token') });
    expect(articles.status).toBe(200);
  });

  test('signIn.email exposes the error code and status', async () => {
    const { client } = createClient();

    const res = await client.signIn.email({ email: credentials.email, password: 'wrong-password' });

    expect(res.data).toBeNull();
    expect(res.error).toMatchObject({ status: 401, code: 'INVALID_EMAIL_OR_PASSWORD' });
  });

  test('changePassword hands over the new token, listSessions and revokeOtherSessions', async () => {
    const other = createClient();
    expect((await other.client.signIn.email(credentials)).error).toBeNull();

    const { client, token } = createClient();
    expect((await client.signIn.email(credentials)).error).toBeNull();
    const before = token();

    const changed = await client.changePassword({
      currentPassword: credentials.password,
      newPassword: 'Frank5678',
      revokeOtherSessions: true,
    });
    expect(changed.error).toBeNull();
    expect(changed.data?.token).toBe(token());
    expect(token()).not.toBe(before);
    credentials.password = 'Frank5678';

    expect((await other.client.getSession()).data).toBeNull();

    expect((await other.client.signIn.email(credentials)).error).toBeNull();
    const sessions = await client.listSessions();
    expect(sessions.error).toBeNull();
    expect(sessions.data).toHaveLength(2);

    expect((await client.revokeOtherSessions()).error).toBeNull();
    expect((await other.client.getSession()).data).toBeNull();
    expect((await client.getSession()).data?.user.email).toBe(credentials.email);
  });

  test('signIn.username, isUsernameAvailable and updateUser', async () => {
    const { client } = createClient();
    expect((await client.signIn.email(credentials)).error).toBeNull();

    expect((await client.updateUser({ name: 'frank' })).error).toBeNull();
    expect((await client.getSession()).data?.user.name).toBe('frank');

    const other = createClient();
    const byUsername = await other.client.signIn.username({
      username: 'frank',
      password: credentials.password,
    });
    expect(byUsername.error).toBeNull();
    expect(byUsername.data?.user.email).toBe(credentials.email);

    const available = await other.client.isUsernameAvailable({ username: 'frank' });
    expect(available.data?.available).toBe(false);
  });

  test('signIn.social reports a disabled provider', async () => {
    const { client } = createClient();

    const res = await client.signIn.social({ provider: 'github', disableRedirect: true });

    // GitHub is not enabled in this app
    expect(res.error).toMatchObject({ status: 404, code: 'PROVIDER_NOT_FOUND' });
  });

  test('signOut ends the session', async () => {
    const { client, token } = createClient();
    expect((await client.signIn.email(credentials)).error).toBeNull();
    const issued = must(token(), 'session token');

    expect((await client.signOut()).error).toBeNull();

    expect((await app.request('/api/articles', { token: issued })).status).toBe(401);
  });
});

describe('better-auth/client in cookie mode', () => {
  const credentials = { name: 'Grace', email: 'grace@example.com', password: 'Grace1234' };

  test('signUp.email, getSession and the content API with the session cookie', async () => {
    const browser = createBrowser();

    const signUp = await browser.client.signUp.email(credentials);
    expect(signUp.error).toBeNull();
    expect(browser.cookies.get('strapi.session_token')).toBe(signUp.data?.token);

    const session = await browser.client.getSession();
    expect(session.error).toBeNull();
    expect(session.data?.user.email).toBe(credentials.email);

    const articles = await browser.fetch(`${app.baseUrl}/api/articles`);
    expect(articles.status).toBe(200);
  });

  test('updateUser and signOut, which clears the cookie', async () => {
    const browser = createBrowser();
    expect((await browser.client.signIn.email(credentials)).error).toBeNull();

    expect((await browser.client.updateUser({ name: 'grace-cookie' })).error).toBeNull();
    expect((await browser.client.getSession()).data?.user.name).toBe('grace-cookie');

    expect((await browser.client.signOut()).error).toBeNull();
    expect(browser.cookies.has('strapi.session_token')).toBe(false);
    expect((await browser.client.getSession()).data).toBeNull();
    expect((await browser.fetch(`${app.baseUrl}/api/articles`)).status).toBe(403);
  });

  test('a page on another origin cannot use the cookie', async () => {
    const browser = createBrowser();
    expect((await browser.client.signIn.email(credentials)).error).toBeNull();

    // The same cookies, sent from a page on an untrusted origin
    const evil = createBrowser('http://evil.test');
    for (const [name, value] of browser.cookies) {
      evil.cookies.set(name, value);
    }

    expect((await evil.client.getSession()).data).toBeNull();
    expect((await evil.fetch(`${app.baseUrl}/api/articles`)).status).toBe(403);
    expect((await evil.client.revokeSessions()).error).toMatchObject({ status: 401 });
    // The session survived the attempt
    expect((await browser.client.getSession()).data?.user.email).toBe(credentials.email);
  });
});
