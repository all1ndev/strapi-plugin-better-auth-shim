import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import type { Context } from 'koa';
import type { Core, Data } from '@strapi/types';
import { buildSessionMetadata } from '@strapi/utils';

import type { Config } from '../config';
import { BetterAuthError } from './errors';

export const PLUGIN_NAME = 'better-auth-shim';
/** The session manager origin of Users & Permissions: shim sessions are U&P sessions. */
export const SESSION_ORIGIN = 'users-permissions';
/** Where the core session manager stores sessions. */
export const SESSION_UID = 'admin::session';
export const USER_UID = 'plugin::users-permissions.user';
export const ROLE_UID = 'plugin::users-permissions.role';
export const AUTH_TOKEN_HEADER = 'set-auth-token';

export interface UpRole {
  id: Data.ID;
  documentId: Data.DocumentID;
  name: string;
  type: string;
}

export interface UpUser {
  id: Data.ID;
  documentId: Data.DocumentID;
  username: string;
  email: string;
  provider?: string;
  password?: string | null;
  confirmed?: boolean | null;
  blocked?: boolean | null;
  confirmationToken?: string | null;
  resetPasswordToken?: string | null;
  createdAt?: string | Date;
  updatedAt?: string | Date;
  role?: UpRole | null;
}

export interface StoredSession {
  sessionId: string;
  userId: string;
  origin?: string;
  deviceId?: string;
  status?: string;
  metadata?: Record<string, unknown> | null;
  expiresAt: Date | string;
  absoluteExpiresAt?: Date | string | null;
  createdAt?: Date | string;
  updatedAt?: Date | string;
}

export interface ShimSession {
  token: string;
  sessionId: string;
  stored: StoredSession;
  user: UpUser;
  /** Where the token came from: a cookie needs a trusted origin on unsafe methods. */
  source: 'header' | 'cookie';
  /** The expiry moved forward on this request: the cookie gets the new date. */
  refreshed: boolean;
}

interface UpSessionsConfig {
  cookie?: { name?: string };
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const BCRYPT_MAX_BYTES = 72;

const toIso = (value: unknown) => (value ? new Date(value as string).toISOString() : null);

export const createShim = (strapi: Core.Strapi) => {
  const config = <K extends keyof Config>(key: K): Config[K] =>
    strapi.plugin(PLUGIN_NAME).config(key) as Config[K];

  const sessionManager = () => strapi.sessionManager(SESSION_ORIGIN);

  const upService = <T = any>(name: string): T =>
    strapi.plugin('users-permissions').service(name) as T;

  const upStore = (key: string) =>
    strapi.store({ type: 'plugin', name: 'users-permissions' }).get({ key }) as Promise<
      Record<string, any>
    >;

  const serverOrigin = () => {
    const url = strapi.config.get<string>('server.url', '');
    try {
      return new URL(url).origin;
    } catch {
      return null;
    }
  };

  const apiPrefix = () => strapi.config.get<string>('api.rest.prefix', '/api');

  /* ------------------------------------------------------------------------------------------- *
   * Origins and redirects
   * ------------------------------------------------------------------------------------------- */

  const trustedOrigins = () =>
    [serverOrigin(), ...config('trustedOrigins').map((origin) => new URL(origin).origin)].filter(
      Boolean
    ) as string[];

  const isTrustedOrigin = (origin: string | undefined | null) => {
    if (!origin) {
      return false;
    }

    try {
      return trustedOrigins().includes(new URL(origin).origin);
    } catch {
      return false;
    }
  };

  /**
   * A redirect target sent by the client (`callbackURL`, `errorCallbackURL`). Relative paths
   * resolve against `server.url`, as Better Auth does against its `baseURL`. Anything that does
   * not land on a trusted origin is refused: no open redirect.
   */
  const resolveRedirect = (target: unknown): string | null => {
    if (typeof target !== 'string' || target === '') {
      return null;
    }

    const base = serverOrigin() ?? 'http://localhost';
    let url: URL;
    try {
      url = new URL(target, base);
    } catch {
      return null;
    }

    if (!['http:', 'https:'].includes(url.protocol) || !isTrustedOrigin(url.origin)) {
      return null;
    }

    return url.toString();
  };

  /**
   * Cookie-carried credentials are refused on unsafe methods unless the request comes from a
   * trusted Origin (or Referer), and on any method when an untrusted Origin is sent. The
   * `Authorization` header is never subject to this check: browsers don't attach it on their own.
   */
  const isCookieRequestAllowed = (ctx: Context) => {
    const origin = ctx.get('origin');

    if (origin) {
      return isTrustedOrigin(origin);
    }

    if (SAFE_METHODS.has(ctx.method)) {
      return true;
    }

    return isTrustedOrigin(ctx.get('referer'));
  };

  /* ------------------------------------------------------------------------------------------- *
   * Tokens
   * ------------------------------------------------------------------------------------------- */

  /**
   * Better Auth's session token format: an id and its HMAC. The id is the session manager's
   * `sessionId`, so U&P's session row is the session: deleting it (sign-out, U&P's own session
   * routes, deleting the user) revokes the token.
   */
  const signingKey = () => {
    const secret =
      strapi.config.get<string>('plugin::users-permissions.jwtSecret') ??
      strapi.config.get<string>('admin.auth.secret');

    if (!secret) {
      throw new Error('better-auth-shim: no users-permissions jwtSecret to sign session tokens');
    }

    return crypto.createHmac('sha256', secret).update(`${PLUGIN_NAME}:session-token`).digest();
  };

  const sign = (sessionId: string) =>
    crypto.createHmac('sha256', signingKey()).update(sessionId).digest('base64url');

  const signToken = (sessionId: string) => `${sessionId}.${sign(sessionId)}`;

  const parseToken = (token: string): string | null => {
    const index = token.lastIndexOf('.');
    if (index <= 0) {
      return null;
    }

    const sessionId = token.slice(0, index);
    const given = Buffer.from(token.slice(index + 1));
    const expected = Buffer.from(sign(sessionId));

    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
      return null;
    }

    return sessionId;
  };

  /**
   * Short-lived signed tokens for links (the change-email verification): the state lives in the
   * token, as Better Auth does, so nothing new is stored.
   */
  const signLinkToken = (purpose: string, payload: Record<string, unknown>, expiresIn: number) =>
    jwt.sign({ ...payload, purpose }, signingKey(), { algorithm: 'HS256', expiresIn });

  const verifyLinkToken = <T extends Record<string, unknown>>(purpose: string, token: string) => {
    try {
      const payload = jwt.verify(token, signingKey(), { algorithms: ['HS256'] }) as T & {
        purpose?: string;
      };
      return payload.purpose === purpose ? payload : null;
    } catch {
      return null;
    }
  };

  const readBearer = (ctx: Context) => {
    const header = ctx.get('authorization');
    if (!header) {
      return null;
    }

    const [scheme, token, ...rest] = header.trim().split(/\s+/);
    if (scheme?.toLowerCase() !== 'bearer' || !token || rest.length > 0) {
      return null;
    }

    // Better Auth's bearer plugin accepts the token URL-encoded, as its cookie holds it.
    try {
      return decodeURIComponent(token);
    } catch {
      return token;
    }
  };

  const readCookie = (ctx: Context) => ctx.cookies.get(config('cookie').name) || null;

  /* ------------------------------------------------------------------------------------------- *
   * Sessions
   * ------------------------------------------------------------------------------------------- */

  const sessions = () => strapi.db.query(SESSION_UID);

  const isLive = (stored: StoredSession | null, now = Date.now()): stored is StoredSession =>
    Boolean(
      stored &&
      stored.status === 'active' &&
      new Date(stored.expiresAt).getTime() > now &&
      (!stored.absoluteExpiresAt || new Date(stored.absoluteExpiresAt).getTime() > now)
    );

  const findStoredSession = async (sessionId: string): Promise<StoredSession | null> =>
    sessions().findOne({ where: { sessionId, origin: SESSION_ORIGIN } });

  /**
   * Better Auth's sliding expiry: a session used `updateAge` after its last extension lives
   * `expiresIn` again from now.
   */
  const slide = async (stored: StoredSession) => {
    const { expiresIn, updateAge } = config('session');
    const now = Date.now();
    const extendedAt = new Date(stored.expiresAt).getTime() - expiresIn * 1000;

    if (now - extendedAt < updateAge * 1000) {
      return { stored, refreshed: false };
    }

    const expiresAt = new Date(now + expiresIn * 1000);
    await sessions().update({ where: { sessionId: stored.sessionId }, data: { expiresAt } });

    return { stored: { ...stored, expiresAt }, refreshed: true };
  };

  const verifyToken = async (token: string, { extend = true } = {}) => {
    const sessionId = parseToken(token);
    if (!sessionId) {
      return null;
    }

    const stored = await findStoredSession(sessionId);
    if (!isLive(stored)) {
      return null;
    }

    return extend ? slide(stored) : { stored, refreshed: false };
  };

  const findUser = async (id: Data.ID | string): Promise<UpUser | null> => {
    const where = { id: Number(id) || id };
    return strapi.db.query(USER_UID).findOne({ where, populate: ['role'] });
  };

  /**
   * Whether a user may hold a session, with U&P's own rules: blocked users never, unconfirmed
   * users not while email confirmation is on.
   */
  const userRefusal = async (user: UpUser) => {
    if (user.blocked) {
      return 'BANNED_USER' as const;
    }

    const advanced = await upStore('advanced');
    if (advanced?.email_confirmation && user.confirmed !== true) {
      return 'EMAIL_NOT_VERIFIED' as const;
    }

    return null;
  };

  const resolveToken = async (
    token: string,
    source: ShimSession['source']
  ): Promise<ShimSession | null> => {
    const verified = await verifyToken(token);
    if (!verified) {
      return null;
    }

    const user = await findUser(verified.stored.userId);
    if (!user || (await userRefusal(user))) {
      return null;
    }

    return {
      token,
      sessionId: verified.stored.sessionId,
      stored: verified.stored,
      user,
      source,
      refreshed: verified.refreshed,
    };
  };

  /** The session of a request: the Bearer token decides alone when there is one. */
  const resolveSession = async (ctx: Context): Promise<ShimSession | null> => {
    const bearer = readBearer(ctx);
    if (bearer) {
      return resolveToken(bearer, 'header');
    }

    const cookie = readCookie(ctx);
    if (!cookie || !isCookieRequestAllowed(ctx)) {
      return null;
    }

    return resolveToken(cookie, 'cookie');
  };

  const createSession = async (ctx: Context, user: UpUser, { rememberMe = true } = {}) => {
    const { sessionId } = await sessionManager().generateRefreshToken(String(user.id), undefined, {
      type: 'refresh',
      metadata: {
        ...buildSessionMetadata({ userAgent: ctx.get('user-agent') }),
        betterAuthShim: true,
        ...(rememberMe ? {} : { dontRememberMe: true }),
      },
    });

    // The shim's lifetime, not U&P's: sliding, with no absolute expiry.
    const expiresAt = new Date(Date.now() + config('session').expiresIn * 1000);
    await sessions().update({ where: { sessionId }, data: { expiresAt, absoluteExpiresAt: null } });

    return { token: signToken(sessionId), sessionId };
  };

  const revokeSession = (userId: Data.ID | string, sessionId: string) =>
    sessionManager().revokeSessionById(String(userId), sessionId);

  const listLiveSessions = async (userId: Data.ID | string) => {
    const now = Date.now();
    const stored = (await sessionManager().listSessions(String(userId))) as StoredSession[];
    return stored.filter((session) => isLive(session, now));
  };

  const revokeOtherSessions = async (userId: Data.ID | string, keep?: string) => {
    const stored = await listLiveSessions(userId);
    await Promise.all(
      stored
        .filter((session) => session.sessionId !== keep)
        .map((session) => revokeSession(userId, session.sessionId))
    );
  };

  /* ------------------------------------------------------------------------------------------- *
   * Transport
   * ------------------------------------------------------------------------------------------- */

  const cookieOptions = ({ persistent = true } = {}) => {
    const cookie = config('cookie');

    return {
      httpOnly: true,
      secure: cookie.secure ?? process.env.NODE_ENV === 'production',
      sameSite: cookie.sameSite,
      path: cookie.path,
      domain: cookie.domain,
      // `rememberMe: false`: a browser-session cookie, as Better Auth sets it.
      maxAge: persistent ? config('session').expiresIn * 1000 : undefined,
      overwrite: true,
    };
  };

  const exposeTokenHeader = (ctx: Context) => {
    const exposed = ctx.response.get('access-control-expose-headers');
    const names = exposed
      ? exposed
          .split(',')
          .map((name) => name.trim().toLowerCase())
          .filter(Boolean)
      : [];

    if (!names.includes(AUTH_TOKEN_HEADER)) {
      ctx.set('access-control-expose-headers', [...names, AUTH_TOKEN_HEADER].join(', '));
    }
  };

  /** Hands the session token to both client modes: the header (Bearer) and the cookie. */
  const sendToken = (ctx: Context, token: string, { persistent = true } = {}) => {
    ctx.set(AUTH_TOKEN_HEADER, token);
    exposeTokenHeader(ctx);
    ctx.cookies.set(config('cookie').name, token, cookieOptions({ persistent }));
  };

  /** After a sliding extension: the cookie gets the new expiry, the token stays the same. */
  const sendRefreshedSession = (ctx: Context, session: ShimSession) => {
    if (session.refreshed) {
      sendToken(ctx, session.token, { persistent: !session.stored.metadata?.dontRememberMe });
    }
  };

  const clearToken = (ctx: Context) => {
    const { maxAge: _maxAge, ...options } = cookieOptions();
    ctx.cookies.set(config('cookie').name, '', { ...options, expires: new Date(0) });
  };

  /**
   * A U&P controller run in refresh mode may have issued its own session: revoke it, the shim
   * issues its own. Its refresh token is in the body or, with U&P's `sessions.httpOnly`, in a
   * cookie, which is dropped from the response.
   */
  const discardIssuedSession = async (ctx: Context) => {
    const body = ctx.body as { refreshToken?: unknown } | null;
    let token = body && typeof body.refreshToken === 'string' ? body.refreshToken : null;

    const cookieName =
      (strapi.config.get('plugin::users-permissions.sessions') as UpSessionsConfig | undefined)
        ?.cookie?.name || 'strapi_up_refresh';
    const cookies = ([] as string[]).concat(ctx.response.headers['set-cookie'] ?? []).map(String);
    const others = cookies.filter((cookie) => {
      // Its signature cookie (`<name>.sig`) goes with it.
      if (cookie.startsWith(`${cookieName}.sig=`)) {
        return false;
      }
      if (!cookie.startsWith(`${cookieName}=`)) {
        return true;
      }
      token = cookie.slice(cookieName.length + 1).split(';')[0] || token;
      return false;
    });

    if (others.length !== cookies.length) {
      ctx.remove('set-cookie');
      if (others.length > 0) {
        ctx.set('set-cookie', others);
      }
    }

    if (token) {
      const result = await sessionManager().validateRefreshToken(token);
      if (result.isValid && result.userId && result.sessionId) {
        await revokeSession(result.userId, result.sessionId);
      }
    }
  };

  /** Through the email plugin, with the sender of U&P's confirmation emails. */
  const sendEmail = async (message: {
    to: string;
    subject: string;
    text: string;
    html: string;
  }) => {
    const templates = await upStore('email');
    const from = templates?.email_confirmation?.options?.from as
      { name?: string; email?: string } | undefined;
    const replyTo = templates?.email_confirmation?.options?.response_email as string | undefined;

    await strapi
      .plugin('email')
      .service('email')
      .send({
        ...message,
        ...(from?.email ? { from: from.name ? `${from.name} <${from.email}>` : from.email } : {}),
        ...(replyTo ? { replyTo } : {}),
      });
  };

  /* ------------------------------------------------------------------------------------------- *
   * Passwords
   * ------------------------------------------------------------------------------------------- */

  /**
   * Better Auth's length limits, U&P's bcrypt limit and U&P's `validationRules.validatePassword`
   * hook, which U&P applies to every new password.
   */
  const validateNewPassword = async (password: string) => {
    const { minLength, maxLength } = config('password');

    if (password.length < minLength) {
      throw new BetterAuthError(400, 'PASSWORD_TOO_SHORT', 'Password too short');
    }

    if (
      password.length > maxLength ||
      new TextEncoder().encode(password).length > BCRYPT_MAX_BYTES
    ) {
      throw new BetterAuthError(400, 'PASSWORD_TOO_LONG', 'Password too long');
    }

    const rules = strapi.config.get('plugin::users-permissions.validationRules') as
      { validatePassword?: (password: string) => boolean | Promise<boolean> } | undefined;

    if (typeof rules?.validatePassword === 'function') {
      let valid = false;
      let message = 'Password validation failed.';
      try {
        valid = await rules.validatePassword(password);
      } catch (error) {
        message = error instanceof Error && error.message ? error.message : message;
      }

      if (!valid) {
        throw new BetterAuthError(400, 'PASSWORD_VALIDATION_FAILED', message);
      }
    }
  };

  const checkPassword = async (user: UpUser, password: string) =>
    Boolean(user.password) &&
    (await upService('user').validatePassword(password, user.password as string));

  /** Through the Document Service, which hashes it, as U&P's `user.edit` does. */
  const setPassword = (user: UpUser, password: string, extra: Record<string, unknown> = {}) =>
    upService('user').edit(user.id, { password, ...extra });

  /* ------------------------------------------------------------------------------------------- *
   * Better Auth shapes
   * ------------------------------------------------------------------------------------------- */

  const toUser = (user: UpUser) => ({
    id: user.documentId,
    name: user.username,
    email: user.email,
    emailVerified: user.confirmed === true,
    image: null,
    createdAt: toIso(user.createdAt),
    updatedAt: toIso(user.updatedAt),
    username: user.username,
    displayUsername: user.username,
    banned: user.blocked === true,
  });

  const toSession = (stored: StoredSession, user: UpUser, token: string) => {
    const metadata = stored.metadata ?? {};

    return {
      id: stored.sessionId,
      token,
      userId: user.documentId,
      expiresAt: toIso(stored.expiresAt),
      createdAt: toIso(stored.createdAt),
      updatedAt: toIso(stored.updatedAt ?? stored.createdAt),
      ipAddress: null,
      userAgent: typeof metadata.deviceName === 'string' ? metadata.deviceName : null,
    };
  };

  return {
    config,
    upService,
    upStore,
    serverOrigin,
    apiPrefix,
    isTrustedOrigin,
    resolveRedirect,
    isCookieRequestAllowed,
    readBearer,
    readCookie,
    signToken,
    parseToken,
    signLinkToken,
    verifyLinkToken,
    sendEmail,
    findStoredSession,
    verifyToken,
    findUser,
    userRefusal,
    resolveSession,
    createSession,
    revokeSession,
    listLiveSessions,
    revokeOtherSessions,
    sendToken,
    sendRefreshedSession,
    clearToken,
    discardIssuedSession,
    validateNewPassword,
    checkPassword,
    setPassword,
    toUser,
    toSession,
  };
};

export type Shim = ReturnType<typeof createShim>;
