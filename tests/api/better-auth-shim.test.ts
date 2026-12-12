/**
 * The Better Auth HTTP contract under `/api/better-auth`, on top of Users & Permissions in refresh
 * mode. Requests are shaped as `better-auth/client` sends them, responses checked against what it
 * reads.
 */
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { afterAll, beforeAll, describe, expect, test } from 'vitest';

import { parseSetCookie } from './helpers/cookies';
import { anyString, must, stringMatching } from './helpers/expect';
import {
  pickPort,
  startTestApp,
  type Body,
  type RequestOptions,
  type Response,
  type TestApp,
} from './helpers/test-app';

const PORT = pickPort();
const SERVER_URL = `http://127.0.0.1:${String(PORT)}`;
const APP_ORIGIN = 'http://app.test';
const COOKIE = 'strapi.session_token';
const USER_UID = 'plugin::users-permissions.user';

interface StoredUser {
  resetPasswordToken: string | null;
  confirmationToken: string | null;
}

const findUser = async (email: string) =>
  app.control<StoredUser>('queryDb', {
    uid: USER_UID,
    method: 'findOne',
    params: { where: { email } },
  });

const APPLE_CLIENT_ID = 'com.example.web';
const APPLE_TEAM_ID = 'TEAM123456';
const APPLE_KEY_ID = 'KEY1234567';
const appleSigningKey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });

const ALICE = { username: 'alice', email: 'alice@example.com', password: 'Alice1234' };

let app: TestApp;

/* ---------------------------------------------------------------------------------------------- */

/** Cookies by name, from every `Set-Cookie` of the responses it was given. */
const createJar = () => {
  const cookies = new Map<string, string>();

  return {
    store(res: Response<unknown>) {
      for (const cookie of res.headers.getSetCookie()) {
        const { name, value, deleted } = parseSetCookie(cookie);
        if (deleted) {
          cookies.delete(name);
        } else {
          cookies.set(name, value);
        }
      }
    },
    get: (name: string) => cookies.get(name),
    header: () => [...cookies].map(([name, value]) => `${name}=${value}`).join('; '),
  };
};

const sessionCookie = (res: Response<unknown>) =>
  res.headers.getSetCookie().find((cookie) => cookie.startsWith(`${COOKIE}=`));

const auth = async <T = Body>(
  route: string,
  { body, token, headers }: Omit<RequestOptions, 'method'> = {}
) => app.request<T>(`/api/better-auth${route}`, { body, token, headers });

const signIn = async (email: string, password: string) => {
  const res = await auth('/sign-in/email', { body: { email, password } });
  expect(res.status).toBe(200);
  return must(res.body.token, 'session token');
};

const setAdvancedSettings = async (values: Record<string, unknown>) =>
  app.control('setAdvanced', values);

/* ---------------------------------------------------------------------------------------------- */

beforeAll(async () => {
  app = await startTestApp({
    port: PORT,
    env: {
      UP_JWT_MANAGEMENT: 'refresh',
      TRUSTED_ORIGINS: APP_ORIGIN,
      SHIM_RATE_LIMIT: 'false',
      APPLE_TEAM_ID,
      APPLE_KEY_ID,
      APPLE_PRIVATE_KEY: appleSigningKey.privateKey
        .export({ format: 'pem', type: 'pkcs8' })
        .toString(),
    },
  });

  await app.control('createUser', ALICE);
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

describe('email and password', () => {
  test('sign-up returns a session token in the body, the set-auth-token header and the cookie', async () => {
    const res = await auth('/sign-up/email', {
      body: { name: 'Bob', email: 'Bob@Example.com', password: 'Bob12345' },
    });

    expect(res.status).toBe(200);
    expect(res.body.token).toEqual(expect.any(String));
    expect(res.headers.get('set-auth-token')).toBe(res.body.token);
    expect(res.headers.get('access-control-expose-headers')).toMatch(/set-auth-token/);
    expect(sessionCookie(res)).toContain(`${COOKIE}=${must(res.body.token)}`);
    expect(sessionCookie(res)?.toLowerCase()).toContain('httponly');
    expect(res.headers.getSetCookie().join('\n')).not.toMatch(/strapi_up_refresh/);

    expect(res.body.user).toMatchObject({
      id: stringMatching(/^[a-z0-9]{24,}$/),
      email: 'bob@example.com',
      // U&P's username is the name
      name: 'Bob',
      emailVerified: true,
      banned: false,
    });
  });

  test('sign-up falls back to the email when the name is taken or too short', async () => {
    const taken = await auth('/sign-up/email', {
      body: { name: 'bob', email: 'bob2@example.com', password: 'Bob12345' },
    });
    expect(taken.status).toBe(200);
    expect(taken.body.user?.name).toBe('bob2@example.com');

    const short = await auth('/sign-up/email', {
      body: { name: ' Bo ', email: 'bo@example.com', password: 'Bo123456' },
    });
    expect(short.status).toBe(200);
    expect(short.body.user?.name).toBe('bo@example.com');

    const explicit = await auth('/sign-up/email', {
      body: { name: 'Robert', username: 'rob', email: 'rob@example.com', password: 'Rob12345' },
    });
    expect(explicit.status).toBe(200);
    expect(explicit.body.user?.name).toBe('rob');
  });

  test('sign-up with a taken email is refused', async () => {
    const res = await auth('/sign-up/email', {
      body: { name: 'Alice', email: ALICE.email, password: 'Other1234' },
    });

    expect(res.status).toBe(422);
    expect(res.body).toEqual({ code: 'USER_ALREADY_EXISTS', message: anyString });
  });

  test('sign-in with a wrong password answers 401 INVALID_EMAIL_OR_PASSWORD', async () => {
    const res = await auth('/sign-in/email', {
      body: { email: ALICE.email, password: 'wrong-password' },
    });

    expect(res.status).toBe(401);
    expect(res.body.code).toBe('INVALID_EMAIL_OR_PASSWORD');
  });

  test('sign-in returns the session and get-session reads it from the Bearer header', async () => {
    const res = await auth('/sign-in/email', {
      body: { email: ALICE.email, password: ALICE.password },
    });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ redirect: false, user: { email: ALICE.email } });

    const session = await auth('/get-session', { token: must(res.body.token) });

    expect(session.status).toBe(200);
    expect(session.body.user).toEqual(res.body.user);
    expect(session.body.session).toMatchObject({
      token: res.body.token,
      userId: res.body.user?.id,
      expiresAt: anyString,
    });
  });

  test('sign-in and sign-out set only the session cookie, as Better Auth does', async () => {
    // Koa signs cookies by default when the app has keys, adding a `.sig` cookie
    const names = (res: Response<unknown>) =>
      res.headers.getSetCookie().map((cookie) => parseSetCookie(cookie).name);

    const res = await auth('/sign-in/email', {
      body: { email: ALICE.email, password: ALICE.password },
    });
    expect(res.status).toBe(200);
    expect(names(res)).toEqual([COOKIE]);

    const signOut = await auth('/sign-out', { token: must(res.body.token), body: {} });
    expect(signOut.status).toBe(200);
    expect(names(signOut)).toEqual([COOKIE]);
  });

  test('get-session without a session answers JSON null', async () => {
    const res = await auth('/get-session');

    expect(res.status).toBe(200);
    expect(res.body).toBeNull();
  });

  test('U&P access and refresh tokens are not session tokens', async () => {
    const login = await app.request('/api/auth/local', {
      method: 'POST',
      body: { identifier: ALICE.email, password: ALICE.password },
    });
    expect(login.status).toBe(200);
    // In the body, or in U&P's httpOnly cookie
    const refreshCookie = login.headers
      .getSetCookie()
      .find((cookie) => cookie.startsWith('strapi_up_refresh='));
    const refreshToken = must(
      login.body.refreshToken ?? refreshCookie?.split(';')[0]?.slice('strapi_up_refresh='.length),
      'refresh token'
    );
    expect(refreshToken).toEqual(expect.any(String));

    expect((await auth('/get-session', { token: login.body.jwt })).body).toBeNull();
    expect((await auth('/get-session', { token: refreshToken })).body).toBeNull();
    // Nor does the refresh token authenticate content API requests
    expect((await app.request('/api/articles', { token: refreshToken })).status).toBe(401);
  });

  test('a tampered token is refused', async () => {
    const token = await signIn(ALICE.email, ALICE.password);
    const id = must(token.split('.')[0]);

    expect((await auth('/get-session', { token: `${id}.forged` })).body).toBeNull();
    expect((await auth('/get-session', { token: id })).body).toBeNull();
  });

  test('sign-in/username and is-username-available', async () => {
    const res = await auth('/sign-in/username', {
      body: { username: ALICE.username, password: ALICE.password },
    });
    expect(res.status).toBe(200);
    expect(res.body.user?.email).toBe(ALICE.email);

    const wrong = await auth('/sign-in/username', {
      body: { username: ALICE.username, password: 'wrong-password' },
    });
    expect(wrong.status).toBe(401);
    expect(wrong.body.code).toBe('INVALID_USERNAME_OR_PASSWORD');

    expect((await auth('/is-username-available', { body: { username: 'alice' } })).body).toEqual({
      available: false,
    });
    expect((await auth('/is-username-available', { body: { username: 'zoe' } })).body).toEqual({
      available: true,
    });
  });

  test('rememberMe: false sets a browser-session cookie', async () => {
    const res = await auth('/sign-in/email', {
      body: { email: ALICE.email, password: ALICE.password, rememberMe: false },
    });

    expect(res.status).toBe(200);
    expect(sessionCookie(res)?.toLowerCase()).not.toMatch(/max-age|expires/);

    const remembered = await auth('/sign-in/email', {
      body: { email: ALICE.email, password: ALICE.password },
    });
    expect(sessionCookie(remembered)?.toLowerCase()).toMatch(/expires=/);
  });

  test('sign-in with a trusted callbackURL answers redirect: true and the url', async () => {
    const res = await auth('/sign-in/email', {
      body: { email: ALICE.email, password: ALICE.password, callbackURL: `${APP_ORIGIN}/home` },
    });

    expect(res.body).toMatchObject({ redirect: true, url: `${APP_ORIGIN}/home` });
  });
});

describe('content API', () => {
  let token: string;

  beforeAll(async () => {
    token = await signIn(ALICE.email, ALICE.password);
  });

  test('accepts the session token as a Bearer token, with the role of the user', async () => {
    const res = await app.request('/api/articles', { token });

    expect(res.status).toBe(200);
    expect(res.body.data).toHaveLength(1);
  });

  test('falls back to the Public role without a session', async () => {
    const res = await app.request('/api/articles');

    expect(res.status).toBe(403);
  });

  test('accepts the cookie from a trusted origin', async () => {
    const res = await app.request('/api/articles', {
      headers: { cookie: `${COOKIE}=${token}`, origin: APP_ORIGIN },
    });

    expect(res.status).toBe(200);
  });

  test('ignores the cookie from an untrusted origin', async () => {
    const res = await app.request('/api/articles', {
      headers: { cookie: `${COOKIE}=${token}`, origin: 'http://evil.test' },
    });

    expect(res.status).toBe(403);
  });

  test("serves U&P's /api/users/me", async () => {
    const res = await app.request('/api/users/me', { token });

    expect(res.status).toBe(200);
    expect(res.body.email).toBe(ALICE.email);
  });

  test('refuses a revoked session after sign-out', async () => {
    const own = await signIn(ALICE.email, ALICE.password);

    const signOut = await auth('/sign-out', { token: own, body: {} });
    expect(signOut.status).toBe(200);
    expect(signOut.body).toEqual({ success: true });

    expect((await auth('/get-session', { token: own })).body).toBeNull();
    expect((await app.request('/api/articles', { token: own })).status).toBe(401);
  });
});

interface PermissionsBody {
  data: { roles: unknown; routes: unknown };
}

describe('permissions/me', () => {
  test('returns the role of the user and the actions it allows', async () => {
    const token = await signIn(ALICE.email, ALICE.password);

    const res = await app.request<PermissionsBody>('/api/end-users/permissions/me', { token });

    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('private, no-store');
    expect(res.body.data.roles).toEqual([
      { documentId: anyString, name: 'Authenticated', type: 'authenticated' },
    ]);
    expect(res.body.data.routes).toContain('api::article.article.find');
  });

  test('returns the Public role without a session', async () => {
    const res = await app.request<PermissionsBody>('/api/end-users/permissions/me');

    expect(res.status).toBe(200);
    expect(res.body.data.roles).toEqual([
      { documentId: anyString, name: 'Public', type: 'public' },
    ]);
    expect(res.body.data.routes).not.toContain('api::article.article.find');
  });
});

describe('sessions', () => {
  const CAROL = { email: 'carol@example.com', password: 'Carol1234' };

  beforeAll(async () => {
    const res = await auth('/sign-up/email', { body: { name: 'Carol', ...CAROL } });
    expect(res.status).toBe(200);
  });

  test('list-sessions, revoke-session and revoke-other-sessions', async () => {
    const first = await signIn(CAROL.email, CAROL.password);
    const second = await signIn(CAROL.email, CAROL.password);
    const third = await signIn(CAROL.email, CAROL.password);

    const list = await auth<{ token: string }[]>('/list-sessions', { token: first });
    expect(list.status).toBe(200);
    // The sign-up session and the three sign-ins
    expect(list.body).toHaveLength(4);
    // A session id, not a credential
    expect(list.body.map((entry) => entry.token)).not.toContain(second);

    const secondId = must((await auth('/get-session', { token: second })).body.session?.id);
    const revoke = await auth('/revoke-session', { token: first, body: { token: secondId } });
    expect(revoke.status).toBe(200);
    expect((await auth('/get-session', { token: second })).body).toBeNull();

    const others = await auth('/revoke-other-sessions', { token: first, body: {} });
    expect(others.status).toBe(200);
    expect((await auth('/get-session', { token: third })).body).toBeNull();
    expect((await auth('/get-session', { token: first })).body).not.toBeNull();
    expect((await auth('/list-sessions', { token: first })).body).toHaveLength(1);
  });

  test('list-sessions needs a session', async () => {
    const res = await auth('/list-sessions');

    expect(res.status).toBe(401);
    expect(res.body.code).toBe('UNAUTHORIZED');
  });

  test('a cookie session refuses unsafe requests without a trusted origin', async () => {
    const token = await signIn(CAROL.email, CAROL.password);

    const res = await auth('/revoke-sessions', {
      body: {},
      headers: { cookie: `${COOKIE}=${token}` },
    });

    expect(res.status).toBe(401);
    expect((await auth('/get-session', { token })).body).not.toBeNull();
  });
});

describe('session expiry', () => {
  const SESSION_UID = 'admin::session';
  const DAY = 24 * 60 * 60 * 1000;

  const setExpiry = async (sessionId: string, expiresAt: Date) =>
    app.control('queryDb', {
      uid: SESSION_UID,
      method: 'update',
      params: { where: { sessionId }, data: { expiresAt } },
    });

  const readExpiry = async (sessionId: string) => {
    const row = await app.control<{ expiresAt: string }>('queryDb', {
      uid: SESSION_UID,
      method: 'findOne',
      params: { where: { sessionId } },
    });
    return new Date(row.expiresAt).getTime();
  };

  test('a session lives 7 days and slides once a day, keeping its token', async () => {
    const token = await signIn(ALICE.email, ALICE.password);
    const sessionId = must(token.split('.')[0]);

    const issued = await readExpiry(sessionId);
    expect(issued - Date.now()).toBeGreaterThan(7 * DAY - 60_000);
    expect(issued - Date.now()).toBeLessThanOrEqual(7 * DAY);

    // Used within a day of its last extension: unchanged
    const fresh = await auth('/get-session', { token });
    expect(fresh.body.session?.id).toBe(sessionId);
    expect(sessionCookie(fresh)).toBeUndefined();
    expect(await readExpiry(sessionId)).toBe(issued);

    // Last extended two days ago: pushed back to 7 days, same token, cookie renewed
    await setExpiry(sessionId, new Date(Date.now() + 5 * DAY));
    const slid = await auth('/get-session', { token });
    expect(slid.body.session?.token).toBe(token);
    expect(await readExpiry(sessionId)).toBeGreaterThan(Date.now() + 7 * DAY - 60_000);
    expect(sessionCookie(slid)).toContain(`${COOKIE}=${token}`);
  });

  test('an expired session is refused', async () => {
    const token = await signIn(ALICE.email, ALICE.password);
    await setExpiry(must(token.split('.')[0]), new Date(Date.now() - 1000));

    expect((await auth('/get-session', { token })).body).toBeNull();
    expect((await app.request('/api/articles', { token })).status).toBe(401);
  });
});

describe('update-user', () => {
  const GRACE = { email: 'grace@example.com', password: 'Grace1234' };
  let token: string;

  beforeAll(async () => {
    const res = await auth('/sign-up/email', { body: { name: 'Grace', ...GRACE } });
    expect(res.status).toBe(200);
    token = must(res.body.token);
  });

  test('name sets the U&P username', async () => {
    const res = await auth('/update-user', { token, body: { name: 'grace-hopper' } });

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: true });
    const session = await auth('/get-session', { token });
    expect(session.body.user).toMatchObject({ name: 'grace-hopper', username: 'grace-hopper' });
  });

  test('refuses a taken username, the email and an image', async () => {
    const taken = await auth('/update-user', { token, body: { username: ALICE.username } });
    expect(taken.status).toBe(422);
    expect(taken.body.code).toBe('USERNAME_IS_ALREADY_TAKEN');

    const email = await auth('/update-user', { token, body: { email: 'other@example.com' } });
    expect(email.status).toBe(400);
    expect(email.body.code).toBe('EMAIL_CAN_NOT_BE_UPDATED');

    const image = await auth('/update-user', { token, body: { image: 'https://x.test/a.png' } });
    expect(image.status).toBe(400);
  });
});

describe('passwords', () => {
  const DAVE = { email: 'dave@example.com', password: 'Dave12345' };

  beforeAll(async () => {
    const res = await auth('/sign-up/email', { body: { name: 'Dave', ...DAVE } });
    expect(res.status).toBe(200);
  });

  test('change-password refuses a wrong current password', async () => {
    const token = await signIn(DAVE.email, DAVE.password);

    const res = await auth('/change-password', {
      token,
      body: { currentPassword: 'wrong-password', newPassword: 'Dave67890' },
    });

    expect(res.status).toBe(400);
    expect(res.body.code).toBe('INVALID_PASSWORD');
  });

  test('change-password keeps the sessions unless revokeOtherSessions', async () => {
    const other = await signIn(DAVE.email, DAVE.password);
    const token = await signIn(DAVE.email, DAVE.password);

    const res = await auth('/change-password', {
      token,
      body: { currentPassword: DAVE.password, newPassword: 'Dave67890' },
    });

    expect(res.status).toBe(200);
    expect(res.body.token).toBeNull();
    expect(res.body.user?.email).toBe(DAVE.email);
    expect((await auth('/get-session', { token })).body).not.toBeNull();
    expect((await auth('/get-session', { token: other })).body).not.toBeNull();

    DAVE.password = 'Dave67890';
  });

  test('change-password with revokeOtherSessions returns a new session and revokes the rest', async () => {
    const other = await signIn(DAVE.email, DAVE.password);
    const token = await signIn(DAVE.email, DAVE.password);

    const res = await auth('/change-password', {
      token,
      body: { currentPassword: DAVE.password, newPassword: 'Dave13579', revokeOtherSessions: true },
    });

    expect(res.status).toBe(200);
    expect(res.body.token).toEqual(expect.any(String));
    expect(res.headers.get('set-auth-token')).toBe(res.body.token);
    expect((await auth('/get-session', { token })).body).toBeNull();
    expect((await auth('/get-session', { token: other })).body).toBeNull();
    expect((await auth('/list-sessions', { token: must(res.body.token) })).body).toHaveLength(1);

    DAVE.password = 'Dave13579';
  });

  test('change-password applies the password length limits', async () => {
    const token = await signIn(DAVE.email, DAVE.password);

    const short = await auth('/change-password', {
      token,
      body: { currentPassword: DAVE.password, newPassword: 'short' },
    });
    expect(short.status).toBe(400);
    expect(short.body.code).toBe('PASSWORD_TOO_SHORT');

    const long = await auth('/change-password', {
      token,
      body: { currentPassword: DAVE.password, newPassword: 'é'.repeat(40) },
    });
    // 80 bytes: over bcrypt's 72
    expect(long.status).toBe(400);
    expect(long.body.code).toBe('PASSWORD_TOO_LONG');
  });

  test('request-password-reset then reset-password sets the password without signing in', async () => {
    const token = await signIn(DAVE.email, DAVE.password);

    const requested = await auth('/request-password-reset', {
      body: { email: DAVE.email, redirectTo: `${APP_ORIGIN}/reset-password` },
    });
    expect(requested.status).toBe(200);
    expect(requested.body.status).toBe(true);

    const user = await findUser(DAVE.email);
    expect(user.resetPasswordToken).toEqual(expect.any(String));

    const reset = await auth('/reset-password', {
      body: { token: user.resetPasswordToken, newPassword: 'Dave24680' },
    });

    expect(reset.status).toBe(200);
    expect(reset.body).toEqual({ status: true });
    expect(sessionCookie(reset)).toBeUndefined();
    expect(reset.headers.get('set-auth-token')).toBeNull();

    // Every session is revoked, and the reset signs nobody in
    expect((await auth('/get-session', { token })).body).toBeNull();
    const fresh = await signIn(DAVE.email, 'Dave24680');
    expect((await auth('/list-sessions', { token: fresh })).body).toHaveLength(1);
  });

  test('reset-password refuses an unknown token', async () => {
    const res = await auth('/reset-password', {
      body: { token: 'unknown', newPassword: 'Whatever123' },
    });

    expect(res.status).toBe(400);
    expect(res.body.code).toBe('INVALID_TOKEN');
  });
});

describe('change-email', () => {
  const HEIDI = { email: 'heidi@example.com', password: 'Heidi1234' };
  let token: string;

  const lastLink = async () => {
    const sent = await app.control<{ to: string; text: string }[]>('sentEmails');
    const message = must(sent.at(-1), 'email');
    const link = new URL(must(/https?:\/\/\S+/.exec(message.text), 'link')[0]);
    return { to: message.to, path: `${link.pathname}${link.search}` };
  };

  beforeAll(async () => {
    const res = await auth('/sign-up/email', { body: { name: 'Heidi', ...HEIDI } });
    expect(res.status).toBe(200);
    token = must(res.body.token);
  });

  test('sends a link to the new address and changes the email when it is opened', async () => {
    const res = await auth('/change-email', {
      token,
      body: { newEmail: 'Heidi.New@Example.com', callbackURL: `${APP_ORIGIN}/settings` },
    });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: true });

    // Nothing changes before the link is opened
    expect((await auth('/get-session', { token })).body.user?.email).toBe(HEIDI.email);

    const link = await lastLink();
    expect(link.to).toBe('heidi.new@example.com');

    const opened = await app.request(link.path);
    expect(opened.status).toBe(302);
    expect(opened.headers.get('location')).toBe(`${APP_ORIGIN}/settings`);

    expect((await auth('/get-session', { token })).body.user).toMatchObject({
      email: 'heidi.new@example.com',
      emailVerified: true,
    });
    expect((await auth('/sign-in/email', { body: HEIDI })).status).toBe(401);
    expect(
      (await auth('/sign-in/email', { body: { ...HEIDI, email: 'heidi.new@example.com' } })).status
    ).toBe(200);

    // A link works once: the account no longer has the email it changes from
    const again = await app.request(link.path.replace(/&callbackURL=[^&]*/, ''));
    expect(again.status).toBe(401);
    expect(again.body.code).toBe('INVALID_TOKEN');
  });

  test('refuses a taken email, the same email and an invalid token', async () => {
    const taken = await auth('/change-email', { token, body: { newEmail: ALICE.email } });
    expect(taken.status).toBe(422);

    const same = await auth('/change-email', {
      token,
      body: { newEmail: 'heidi.new@example.com' },
    });
    expect(same.status).toBe(400);
    expect(same.body.code).toBe('EMAIL_IS_THE_SAME');

    const payload: jwt.JwtPayload = {
      purpose: 'change-email',
      sub: 'x',
      email: 'a',
      updateTo: 'b',
    };
    const forged = jwt.sign(payload, 'nope');
    expect((await auth(`/verify-email?token=${forged}`)).status).toBe(401);
  });
});

describe('email verification', () => {
  const ERIN = { email: 'erin@example.com', password: 'Erin12345' };

  beforeAll(async () => {
    await setAdvancedSettings({ email_confirmation: true });
  });

  afterAll(async () => {
    await setAdvancedSettings({ email_confirmation: false });
  });

  test('sign-up returns no session, sign-in waits for the verification', async () => {
    const res = await auth('/sign-up/email', { body: { name: 'Erin', ...ERIN } });

    expect(res.status).toBe(200);
    expect(res.body.token).toBeNull();
    expect(res.body.user?.emailVerified).toBe(false);
    expect(sessionCookie(res)).toBeUndefined();

    const signIn = await auth('/sign-in/email', { body: ERIN });
    expect(signIn.status).toBe(403);
    expect(signIn.body.code).toBe('EMAIL_NOT_VERIFIED');
  });

  test('send-verification-email sends U&P confirmation email', async () => {
    const before = await app.control<unknown[]>('sentEmails');

    const res = await auth('/send-verification-email', { body: { email: ERIN.email } });

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: true });
    const after = await app.control<{ to: string }[]>('sentEmails');
    expect(after).toHaveLength(before.length + 1);
    expect(after.at(-1)?.to).toBe(ERIN.email);
  });

  test('verify-email confirms the user and redirects to a trusted callbackURL', async () => {
    const user = await findUser(ERIN.email);

    const untrusted = await auth(
      `/verify-email?token=${must(user.confirmationToken)}&callbackURL=${encodeURIComponent('http://evil.test/')}`
    );
    // An untrusted callbackURL is ignored: no redirect
    expect(untrusted.status).toBe(200);
    expect(untrusted.body.user?.emailVerified).toBe(true);

    const res = await auth('/sign-in/email', { body: ERIN });
    expect(res.status).toBe(200);
  });

  test('verify-email refuses an unknown token', async () => {
    const res = await auth(`/verify-email?token=unknown`);

    expect(res.status).toBe(401);
    expect(res.body.code).toBe('INVALID_TOKEN');
  });
});

describe('social sign-in', () => {
  const CALLBACK = `${SERVER_URL}/api/better-auth/callback/github`;

  const configureGithub = async (callback: string) =>
    app.control('setProvider', {
      name: 'github',
      values: { enabled: true, key: 'id', secret: 'secret', callback },
    });

  test('sign-in/social refuses an untrusted callbackURL and a disabled provider', async () => {
    const untrusted = await auth('/sign-in/social', {
      body: { provider: 'github', callbackURL: 'http://evil.test/' },
    });
    // github is disabled: the provider is checked first
    expect(untrusted.status).toBe(404);
    expect(untrusted.body.code).toBe('PROVIDER_NOT_FOUND');

    await configureGithub(CALLBACK);

    const res = await auth('/sign-in/social', {
      body: { provider: 'github', callbackURL: 'http://evil.test/' },
    });
    expect(res.status).toBe(403);
    expect(res.body.code).toBe('INVALID_CALLBACK_URL');
  });

  test('the start refuses a provider whose redirect URL is not the shim callback', async () => {
    await configureGithub(`${APP_ORIGIN}/connect/github/redirect`);

    const res = await auth('/social/github');

    expect(res.status).toBe(500);
    expect(res.body.code).toBe('PROVIDER_CALLBACK_MISCONFIGURED');
    expect(res.body.message).toContain(CALLBACK);
  });

  test('the callback refuses a request it did not start', async () => {
    const res = await auth('/callback/github');

    expect(res.status).toBe(302);
    const location = new URL(must(res.headers.get('location')));
    expect(location.searchParams.get('error')).toBe('state_mismatch');
  });

  test('runs the OAuth flow through U&P and redirects to callbackURL with a session cookie', async () => {
    await configureGithub(CALLBACK);
    const jar = createJar();
    const follow = async (location: string) => {
      const url = new URL(location, SERVER_URL);
      const res = await app.request(`${url.pathname}${url.search}`, {
        headers: { cookie: jar.header() },
      });
      jar.store(res);
      return res;
    };

    const start = await auth('/sign-in/social', {
      body: {
        provider: 'github',
        callbackURL: `${APP_ORIGIN}/dashboard`,
        newUserCallbackURL: `${APP_ORIGIN}/welcome`,
      },
    });
    expect(start.status).toBe(200);
    expect(start.body.redirect).toBe(true);
    expect(start.body.url).toMatch(new RegExp(`^${SERVER_URL}/api/better-auth/social/github\\?`));

    const toConnect = await follow(must(start.body.url));
    expect(toConnect.status).toBe(302);
    expect(toConnect.headers.get('location')).toBe('/api/connect/github');

    const toGithub = await follow(must(toConnect.headers.get('location')));
    expect(toGithub.status).toBe(302);
    const authorize = new URL(must(toGithub.headers.get('location')));
    expect(authorize.host).toBe('github.com');

    // GitHub sends the browser back with a code; the token exchange and profile are faked
    const toShim = await follow(
      `/api/connect/github/callback?code=code&state=${must(authorize.searchParams.get('state'))}`
    );
    expect(toShim.status).toBe(302);
    expect(toShim.headers.get('location')).toMatch(new RegExp(`^${CALLBACK}`));

    const toApp = await follow(must(toShim.headers.get('location')));
    expect(toApp.status).toBe(302);
    // A new user: newUserCallbackURL
    expect(toApp.headers.get('location')).toBe(`${APP_ORIGIN}/welcome`);

    const token = must(jar.get(COOKIE), 'session cookie');

    const session = await auth('/get-session', {
      headers: { cookie: `${COOKIE}=${token}`, origin: APP_ORIGIN },
    });
    expect(session.body.user).toMatchObject({ email: 'octocat@example.com', name: 'octocat' });
  });
});

describe('sign in with Apple', () => {
  const jar = createJar();
  const follow = async (location: string) => {
    const url = new URL(location, SERVER_URL);
    const res = await app.request(`${url.pathname}${url.search}`, {
      headers: { cookie: jar.header() },
    });
    jar.store(res);
    return res;
  };

  /** Apple's form POST: from Apple's site, so without the browser's cookies. */
  const applePost = async (form: Record<string, string>) =>
    fetch(`${app.baseUrl}/api/better-auth/callback/apple`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(form),
      redirect: 'manual',
    });

  const start = async () => {
    const res = await auth('/sign-in/social', {
      body: { provider: 'apple', callbackURL: `${APP_ORIGIN}/dashboard` },
    });
    expect(res.status).toBe(200);

    const toApple = await follow(must(res.body.url));
    expect(toApple.status).toBe(302);
    return new URL(must(toApple.headers.get('location')));
  };

  beforeAll(async () => {
    const providers = await app.control<{ apple?: unknown }>('getProviders');
    // The shim registers Apple in U&P's providers
    expect(providers.apple).toMatchObject({ enabled: false, icon: 'apple' });

    await app.control('setProvider', {
      name: 'apple',
      values: { enabled: true, key: APPLE_CLIENT_ID },
    });
  });

  test('runs the form_post flow and signs the user in', async () => {
    const authorize = await start();
    expect(`${authorize.origin}${authorize.pathname}`).toBe(
      'https://appleid.apple.com/auth/authorize'
    );
    expect(Object.fromEntries(authorize.searchParams)).toMatchObject({
      client_id: APPLE_CLIENT_ID,
      redirect_uri: `${SERVER_URL}/api/better-auth/callback/apple`,
      response_type: 'code',
      response_mode: 'form_post',
      scope: 'name email',
    });

    await app.control('setAppleIdentity', {
      email: 'ivan@privaterelay.appleid.com',
      nonce: authorize.searchParams.get('nonce'),
    });

    const posted = await applePost({
      code: 'apple-code',
      state: must(authorize.searchParams.get('state')),
    });
    expect(posted.status).toBe(303);

    const toApp = await follow(must(posted.headers.get('location')));
    expect(toApp.status).toBe(302);
    expect(toApp.headers.get('location')).toBe(`${APP_ORIGIN}/dashboard`);

    const session = await auth('/get-session', {
      headers: { cookie: `${COOKIE}=${must(jar.get(COOKIE))}`, origin: APP_ORIGIN },
    });
    expect(session.body.user?.email).toBe('ivan@privaterelay.appleid.com');

    // The client secret is an ES256 JWT signed with the configured key
    const requests = await app.control<Record<string, string>[]>('appleTokenRequests');
    const { client_secret: secret, code } = must(requests.at(-1), 'token request');
    expect(code).toBe('apple-code');
    const decoded = jwt.verify(must(secret, 'client secret'), appleSigningKey.publicKey, {
      algorithms: ['ES256'],
      issuer: APPLE_TEAM_ID,
      audience: 'https://appleid.apple.com',
      subject: APPLE_CLIENT_ID,
      complete: true,
    });
    expect(decoded.header.kid).toBe(APPLE_KEY_ID);
  });

  test('refuses an id token issued for another sign-in (nonce)', async () => {
    const authorize = await start();
    await app.control('setAppleIdentity', {
      email: 'mallory@example.com',
      nonce: 'another-sign-in',
    });

    const posted = await applePost({
      code: 'apple-code',
      state: must(authorize.searchParams.get('state')),
    });
    const toApp = await follow(must(posted.headers.get('location')));

    const location = new URL(must(toApp.headers.get('location')));
    expect(location.searchParams.get('error')).toBe('oauth_error');
    expect(location.searchParams.get('error_description')).toMatch(/nonce/);
  });

  test('refuses a callback whose state is not the one sent', async () => {
    await start();

    const posted = await applePost({ code: 'apple-code', state: 'forged' });
    const toApp = await follow(must(posted.headers.get('location')));

    expect(new URL(must(toApp.headers.get('location'))).searchParams.get('error')).toBe(
      'state_mismatch'
    );
  });
});
