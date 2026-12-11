/**
 * The real `better-auth/client` against the shim, configured as a
 * frontend in Bearer mode would be: `basePath` is the only difference with the upstream
 * end-users plugin, which serves `/api/auth`. Users & Permissions runs in its default JWT mode:
 * the shim doesn't depend on it.
 */
import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import { createAuthClient } from 'better-auth/client';
import { usernameClient } from 'better-auth/client/plugins';

import { startTestApp, type TestApp } from './helpers/test-app';

let app: TestApp;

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
        if (issued) {
          token = issued;
        }
      },
    },
  });

  return { client, token: () => token };
};

beforeAll(async () => {
  app = await startTestApp({ env: { SHIM_RATE_LIMIT: 'false' } });

  await app.control('createEntry', { uid: 'api::article.article', data: { title: 'Hello' } });
  await app.control('enableActions', {
    role: 'authenticated',
    actions: ['api::article.article.find'],
  });
});

afterAll(() => app?.stop());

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

    const articles = await app.request('/api/articles', { token: token()! });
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
    const issued = token()!;

    expect((await client.signOut()).error).toBeNull();

    expect((await app.request('/api/articles', { token: issued })).status).toBe(401);
  });
});
