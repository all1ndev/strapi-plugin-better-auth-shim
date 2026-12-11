import type { Context } from 'koa';
import type { Core } from '@strapi/types';

import crypto from 'node:crypto';

import {
  buildAuthorizeUrl,
  exchangeCode,
  isAppleConfigured,
  verifyIdToken,
} from '../utils/apple.ts';
import { BetterAuthError, unauthorized } from '../utils/errors.ts';
import { createShim, type ShimSession, type UpUser, USER_UID } from '../utils/shim.ts';
import { isNonEmpty } from '../utils/strings.ts';

type Body = Record<string, unknown>;

/** What the shim keeps in the Koa session between a social sign-in's start and its callback. */
interface SocialState {
  provider: string;
  callbackURL?: string;
  errorCallbackURL?: string;
  newUserCallbackURL?: string;
  rememberMe?: 'false';
  /** Apple: the OAuth `state` and the id token `nonce`. */
  oauthState?: string;
  nonce?: string;
}

/** The Koa session of U&P's `grant` flow. */
interface KoaSession {
  betterAuthShim?: SocialState | undefined;
  grant?: { response?: unknown };
}

type UpAuthAction = 'register' | 'forgotPassword' | 'sendEmailConfirmation';

const bodyOf = (ctx: Context): Body => {
  const { body } = ctx.request as { body?: unknown };
  return typeof body === 'object' && body !== null ? (body as Body) : {};
};

const koaSessionOf = (ctx: Context) => (ctx as { session?: KoaSession | null }).session ?? null;

const requireString = (body: Body, key: string) => {
  const value = body[key];
  if (typeof value !== 'string' || value === '') {
    throw new BetterAuthError(400, 'VALIDATION_ERROR', `${key} is required`);
  }
  return value;
};

const optionalString = (body: Body, key: string) => {
  const value = body[key];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw new BetterAuthError(400, 'VALIDATION_ERROR', `${key} must be a string`);
  }
  return value;
};

const sendJson = (ctx: Context, body: unknown, status = 200) => {
  ctx.status = status;
  if (body === null) {
    // Koa answers a null body with 204; Better Auth's client expects JSON `null`.
    ctx.type = 'application/json';
    ctx.body = 'null';
    return;
  }
  ctx.body = body;
};

const REDIRECT_KEYS = ['callbackURL', 'errorCallbackURL', 'newUserCallbackURL'] as const;

/** A change-email link's payload, once its signature and purpose are checked. */
const readEmailChange = (payload: Record<string, unknown> | null) => {
  if (payload === null) {
    return null;
  }
  const { sub, email, updateTo } = payload;
  return typeof sub === 'string' && typeof email === 'string' && typeof updateTo === 'string'
    ? { sub, email, updateTo }
    : null;
};

export default ({ strapi }: { strapi: Core.Strapi }) => {
  const shim = createShim(strapi);

  /**
   * Runs a Users & Permissions auth action on this request with a U&P-shaped body, so its
   * settings (allow register, email confirmation, default role, validation rules, emails) apply
   * unchanged. Its response is left in `ctx.body` for the caller to reshape.
   */
  const runUsersPermissions = async (ctx: Context, action: UpAuthAction, body: Body) => {
    const request = ctx.request as { body?: unknown };
    const originalBody = request.body;

    request.body = body;
    ctx['params'] = {};
    // Keep a refresh token U&P issues in the body, where `discardIssuedSession` reads it.
    delete ctx.request.headers['x-strapi-refresh-cookie'];

    try {
      const controller = strapi
        .plugin('users-permissions')
        .controller<
          Record<UpAuthAction, (ctx: Context, next: () => Promise<void>) => Promise<unknown>>
        >('auth');
      await controller[action](ctx, async () => {
        // U&P's auth actions answer the request: nothing runs after them.
      });
    } finally {
      request.body = originalBody;
    }
  };

  const requireSession = async (ctx: Context): Promise<ShimSession> => {
    const session = await shim.resolveSession(ctx);
    if (!session) {
      throw unauthorized();
    }
    shim.sendRefreshedSession(ctx, session);
    return session;
  };

  const startSession = async (ctx: Context, user: UpUser, body: Body) => {
    const refusal = await shim.userRefusal(user);
    if (refusal === 'EMAIL_NOT_VERIFIED') {
      throw new BetterAuthError(403, refusal, 'Email not verified');
    }
    if (refusal === 'BANNED_USER') {
      throw new BetterAuthError(403, refusal, 'You have been banned from this application');
    }

    const rememberMe = body['rememberMe'] !== false;
    const { token } = await shim.createSession(ctx, user, { rememberMe });
    shim.sendToken(ctx, token, { persistent: rememberMe });

    return token;
  };

  const signInWithPassword = async (
    ctx: Context,
    where: Record<string, unknown>,
    password: string,
    invalid: BetterAuthError
  ) => {
    const body = bodyOf(ctx);

    // U&P's `POST /auth/local` needs the email provider enabled: so does the shim.
    const grant = await shim.upStore('grant');
    if (grant?.['email']?.enabled !== true) {
      throw new BetterAuthError(400, 'EMAIL_PASSWORD_DISABLED', 'This provider is disabled');
    }

    const user = (await strapi.db
      .query(USER_UID)
      .findOne({ where: { provider: 'local', ...where }, populate: ['role'] })) as UpUser | null;

    if (!user || !(await shim.checkPassword(user, password))) {
      throw invalid;
    }

    const token = await startSession(ctx, user, body);
    const callbackURL = shim.resolveRedirect(body['callbackURL']);

    sendJson(ctx, {
      redirect: callbackURL !== null,
      token,
      ...(callbackURL === null ? {} : { url: callbackURL }),
      user: shim.toUser(user),
    });
  };

  const isUsernameTaken = async (username: string, exceptId?: UpUser['id']) => {
    // Case-insensitive on every database, as MySQL's collation is: `Bob` takes `bob`
    const count = await strapi.db.query(USER_UID).count({
      where: {
        $or: [{ username: { $eqi: username } }, { email: { $eqi: username } }],
        ...(exceptId === undefined ? {} : { id: { $ne: exceptId } }),
      },
    });
    return count > 0;
  };

  return {
    async signUpEmail(ctx: Context) {
      const body = bodyOf(ctx);
      const email = requireString(body, 'email').trim().toLowerCase();
      const password = requireString(body, 'password');
      // U&P requires a unique username. An explicit `username` (Better Auth's username plugin)
      // is used as given. Otherwise `name`, which Better Auth doesn't keep unique: when it is too
      // short or taken, the email, unique like every email.
      const name = optionalString(body, 'name')?.trim() ?? '';
      const explicit = optionalString(body, 'username');
      const username = isNonEmpty(explicit)
        ? explicit
        : name.length >= 3 && !(await isUsernameTaken(name))
          ? name
          : email;

      await shim.validateNewPassword(password);
      await runUsersPermissions(ctx, 'register', { username, email, password });

      const response = ctx.body as { user?: { id?: number } } | null | undefined;
      const userId = response?.user?.id;
      const user = userId === undefined ? null : await shim.findUser(userId);
      if (!user) {
        throw new BetterAuthError(500, 'FAILED_TO_CREATE_USER', 'Failed to create user');
      }

      // In refresh mode U&P signed the user in: its session is replaced by a shim one.
      await shim.discardIssuedSession(ctx);

      // With email confirmation on, Better Auth answers `token: null` and starts no session.
      const advanced = await shim.upStore('advanced');
      let token: string | null = null;
      if (advanced?.email_confirmation !== true) {
        token = await startSession(ctx, user, body);
      }

      sendJson(ctx, { token, user: shim.toUser(user) });
    },

    async signInEmail(ctx: Context) {
      const body = bodyOf(ctx);
      const email = requireString(body, 'email').trim().toLowerCase();
      const password = requireString(body, 'password');

      await signInWithPassword(
        ctx,
        { email },
        password,
        new BetterAuthError(401, 'INVALID_EMAIL_OR_PASSWORD', 'Invalid email or password')
      );
    },

    async signInUsername(ctx: Context) {
      const body = bodyOf(ctx);
      const username = requireString(body, 'username').trim();
      const password = requireString(body, 'password');

      await signInWithPassword(
        ctx,
        { username },
        password,
        new BetterAuthError(401, 'INVALID_USERNAME_OR_PASSWORD', 'Invalid username or password')
      );
    },

    async isUsernameAvailable(ctx: Context) {
      const username = requireString(bodyOf(ctx), 'username').trim();
      sendJson(ctx, { available: !(await isUsernameTaken(username)) });
    },

    async signOut(ctx: Context) {
      const session = await shim.resolveSession(ctx);
      if (session) {
        await shim.revokeSession(session.user.id, session.sessionId);
      }

      shim.clearToken(ctx);
      sendJson(ctx, { success: true });
    },

    async getSession(ctx: Context) {
      const session = await shim.resolveSession(ctx);
      if (!session) {
        sendJson(ctx, null);
        return;
      }

      shim.sendRefreshedSession(ctx, session);
      sendJson(ctx, {
        session: shim.toSession(session.stored, session.user, session.token),
        user: shim.toUser(session.user),
      });
    },

    async updateUser(ctx: Context) {
      const session = await requireSession(ctx);
      const body = bodyOf(ctx);

      if ('email' in body) {
        throw new BetterAuthError(400, 'EMAIL_CAN_NOT_BE_UPDATED', 'Email can not be updated');
      }

      const unsupported = Object.keys(body).filter(
        (key) => !['name', 'username', 'displayUsername', 'image'].includes(key)
      );
      if (unsupported.length > 0) {
        throw new BetterAuthError(
          400,
          'VALIDATION_ERROR',
          `${unsupported.join(', ')} can not be updated`
        );
      }

      if (body['image'] !== undefined && body['image'] !== null) {
        throw new BetterAuthError(400, 'VALIDATION_ERROR', 'Users & Permissions has no user image');
      }

      // U&P users have one name: the username. `name`, `username` and `displayUsername` set it.
      const [given] = [body['username'], body['displayUsername'], body['name']].filter(
        (value) => value !== undefined
      );
      if (given !== undefined && typeof given !== 'string') {
        throw new BetterAuthError(400, 'VALIDATION_ERROR', 'name must be a string');
      }
      const username = given?.trim();

      if (username !== undefined) {
        if (username.length < 3) {
          throw new BetterAuthError(400, 'USERNAME_TOO_SHORT', 'Username is too short');
        }
        if (
          username !== session.user.username &&
          (await isUsernameTaken(username, session.user.id))
        ) {
          throw new BetterAuthError(
            422,
            'USERNAME_IS_ALREADY_TAKEN',
            'Username is already taken. Please try another.'
          );
        }

        await shim.upService('user').edit(session.user.id, { username });
      }

      sendJson(ctx, { status: true });
    },

    async signInSocial(ctx: Context) {
      const body = bodyOf(ctx);
      const provider = requireString(body, 'provider');

      const grant = await shim.upStore('grant');
      if (provider === 'email' || grant?.[provider]?.enabled !== true) {
        throw new BetterAuthError(404, 'PROVIDER_NOT_FOUND', 'Provider not found');
      }

      const params = new URLSearchParams();
      for (const key of REDIRECT_KEYS) {
        if (body[key] === undefined) {
          continue;
        }
        const resolved = shim.resolveRedirect(body[key]);
        if (resolved === null) {
          throw new BetterAuthError(403, 'INVALID_CALLBACK_URL', `Invalid ${key}`);
        }
        params.set(key, resolved);
      }
      if (body['rememberMe'] === false) {
        params.set('rememberMe', 'false');
      }

      const start = `${shim.serverOrigin() ?? ''}${shim.apiPrefix()}/better-auth/social/${encodeURIComponent(provider)}`;
      const query = params.toString();

      sendJson(ctx, {
        url: query ? `${start}?${query}` : start,
        redirect: body['disableRedirect'] !== true,
      });
    },

    async socialStart(ctx: Context) {
      const { provider } = ctx['params'] as { provider: string };
      const grant = await shim.upStore('grant');
      const settings = grant?.[provider];

      if (provider === 'email' || settings?.enabled !== true) {
        throw new BetterAuthError(404, 'PROVIDER_NOT_FOUND', 'Provider not found');
      }

      const state: SocialState = { provider };
      for (const key of REDIRECT_KEYS) {
        const value = ctx.query[key];
        if (value === undefined) {
          continue;
        }
        const resolved = shim.resolveRedirect(value);
        if (resolved === null) {
          throw new BetterAuthError(403, 'INVALID_CALLBACK_URL', `Invalid ${key}`);
        }
        state[key] = resolved;
      }
      if (ctx.query['rememberMe'] === 'false') {
        state.rememberMe = 'false';
      }

      const session = koaSessionOf(ctx);
      if (!session) {
        throw new BetterAuthError(
          500,
          'SESSION_MIDDLEWARE_MISSING',
          'Session middleware is required'
        );
      }

      const callback = `${shim.serverOrigin() ?? ''}${shim.apiPrefix()}/better-auth/callback/${provider}`;

      // Apple: the shim runs the OAuth flow, U&P's has no Apple support.
      if (provider === 'apple') {
        const apple = shim.config('apple');
        if (!isAppleConfigured(apple) || !isNonEmpty(settings.key)) {
          throw new BetterAuthError(
            500,
            'APPLE_NOT_CONFIGURED',
            'Set the Apple Services ID in the providers settings, and apple.teamId, apple.keyId and apple.privateKey in the better-auth-shim config'
          );
        }

        const oauthState = crypto.randomBytes(24).toString('base64url');
        const nonce = crypto.randomBytes(24).toString('base64url');
        session.betterAuthShim = { ...state, oauthState, nonce };

        ctx.redirect(
          buildAuthorizeUrl({
            clientId: settings.key,
            redirectUri: callback,
            state: oauthState,
            nonce,
          })
        );
        return;
      }

      // U&P sends the browser back to the provider's "redirect URL" once the provider answered;
      // it must be the shim's callback, which turns U&P's grant response into a session.
      const configured = URL.parse(settings.callback ?? '');
      if (!configured || `${configured.origin}${configured.pathname}` !== callback) {
        throw new BetterAuthError(
          500,
          'PROVIDER_CALLBACK_MISCONFIGURED',
          `Set the redirect URL of the ${provider} provider to ${callback}`
        );
      }

      session.betterAuthShim = state;
      ctx.redirect(`${shim.apiPrefix()}/connect/${encodeURIComponent(provider)}`);
    },

    /**
     * Apple posts its callback from its own site, so the SameSite=Lax session cookie isn't sent.
     * Better Auth answers it with a redirect to the same URL as a GET, which carries the cookie.
     */
    socialFormPost(ctx: Context) {
      const { provider } = ctx['params'] as { provider: string };
      const body = bodyOf(ctx);
      const params = new URLSearchParams();

      for (const key of ['code', 'state', 'error', 'error_description']) {
        const value = body[key];
        if (typeof value === 'string') {
          params.set(key, value);
        }
      }

      ctx.status = 303;
      ctx.redirect(
        `${shim.apiPrefix()}/better-auth/callback/${encodeURIComponent(provider)}?${params}`
      );
    },

    async socialCallback(ctx: Context) {
      const { provider } = ctx['params'] as { provider: string };
      const koaSession = koaSessionOf(ctx);
      const state = koaSession?.betterAuthShim;
      let grantResponse = koaSession?.grant?.response;

      if (koaSession) {
        koaSession.betterAuthShim = undefined;
        koaSession.grant = {};
      }

      const fallback = shim.serverOrigin() ?? '/';
      const success = state?.callbackURL ?? fallback;
      const failure = state?.errorCallbackURL ?? success;

      const fail = (error: string, description?: string) => {
        const url = new URL(failure, fallback);
        url.searchParams.set('error', error);
        if (isNonEmpty(description)) {
          url.searchParams.set('error_description', description);
        }
        ctx.redirect(url.toString());
      };

      if (state?.provider !== provider) {
        fail('state_mismatch');
        return;
      }

      if (typeof ctx.query['error'] === 'string') {
        fail(
          ctx.query['error'],
          typeof ctx.query['error_description'] === 'string'
            ? ctx.query['error_description']
            : undefined
        );
        return;
      }

      if (provider === 'apple') {
        if (!isNonEmpty(state.oauthState) || ctx.query['state'] !== state.oauthState) {
          fail('state_mismatch');
          return;
        }
        if (typeof ctx.query['code'] !== 'string') {
          fail('oauth_error', 'Missing code');
          return;
        }

        try {
          const grant = await shim.upStore('grant');
          const clientId = grant?.['apple']?.key;
          const apple = shim.config('apple');
          if (!isNonEmpty(clientId) || !isAppleConfigured(apple)) {
            throw new Error('Sign in with Apple is not configured');
          }
          const tokens = await exchangeCode({
            config: apple,
            clientId,
            code: ctx.query['code'],
            redirectUri: `${shim.serverOrigin() ?? ''}${shim.apiPrefix()}/better-auth/callback/apple`,
          });
          // The nonce binds the id token to this browser's sign-in.
          await verifyIdToken(tokens.id_token, { clientId, nonce: state.nonce });
          grantResponse = tokens;
        } catch (error) {
          fail('oauth_error', error instanceof Error ? error.message : undefined);
          return;
        }
      }

      if (grantResponse === undefined || grantResponse === null) {
        fail('oauth_error', 'OAuth authentication requires a completed provider session');
        return;
      }

      let user: UpUser | null;
      let isNewUser: boolean;
      const startedAt = Date.now();
      try {
        const connected = await shim
          .upService('providers')
          .connect(provider, grantResponse, { grantResponse });
        user = await shim.findUser(connected.id);
        // U&P doesn't say whether it created the user: one created by this request is new.
        isNewUser =
          user?.createdAt !== undefined && new Date(user.createdAt).getTime() >= startedAt - 1000;
      } catch (error) {
        fail('oauth_error', error instanceof Error ? error.message : undefined);
        return;
      }

      if (!user) {
        fail('oauth_error', 'User not found');
        return;
      }

      if (user.blocked === true) {
        fail('banned');
        return;
      }

      const rememberMe = state.rememberMe !== 'false';
      const { token } = await shim.createSession(ctx, user, { rememberMe });
      shim.sendToken(ctx, token, { persistent: rememberMe });

      ctx.redirect(
        isNewUser && isNonEmpty(state.newUserCallbackURL) ? state.newUserCallbackURL : success
      );
    },

    /**
     * Better Auth's change-email for a verified user: a link to the new address, whose signed
     * token holds the change. Nothing is stored until the link is opened. U&P finds social users
     * by email and provider: only email/password users can change theirs.
     */
    async changeEmail(ctx: Context) {
      const session = await requireSession(ctx);
      const body = bodyOf(ctx);
      const newEmail = requireString(body, 'newEmail').trim().toLowerCase();
      const callbackURL = shim.resolveRedirect(body['callbackURL']);

      if (body['callbackURL'] !== undefined && callbackURL === null) {
        throw new BetterAuthError(403, 'INVALID_CALLBACK_URL', 'Invalid callbackURL');
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(newEmail)) {
        throw new BetterAuthError(400, 'INVALID_EMAIL', 'Invalid email');
      }
      if (newEmail === session.user.email) {
        throw new BetterAuthError(400, 'EMAIL_IS_THE_SAME', 'Email is the same');
      }
      if (isNonEmpty(session.user.provider) && session.user.provider !== 'local') {
        throw new BetterAuthError(
          400,
          'EMAIL_CAN_NOT_BE_UPDATED',
          'The email of a social account can not be changed'
        );
      }

      const taken = await strapi.db.query(USER_UID).count({ where: { email: newEmail } });
      if (taken > 0) {
        throw new BetterAuthError(422, 'USER_ALREADY_EXISTS', 'User already exists');
      }

      const token = shim.signLinkToken(
        'change-email',
        { sub: session.user.documentId, email: session.user.email, updateTo: newEmail },
        shim.config('changeEmailExpiresIn')
      );

      const link = new URL(
        `${shim.serverOrigin() ?? ''}${shim.apiPrefix()}/better-auth/verify-email`
      );
      link.searchParams.set('token', token);
      if (callbackURL !== null) {
        link.searchParams.set('callbackURL', callbackURL);
      }

      await shim.sendEmail({
        to: newEmail,
        subject: 'Verify your new email address',
        text: `Open this link to use ${newEmail} for your account: ${link}`,
        html: `<p>Open this link to use ${newEmail} for your account:</p><p><a href="${link}">${link}</a></p>`,
      });

      sendJson(ctx, { status: true });
    },

    async requestPasswordReset(ctx: Context) {
      const email = requireString(bodyOf(ctx), 'email').trim().toLowerCase();

      await runUsersPermissions(ctx, 'forgotPassword', { email });

      sendJson(ctx, {
        status: true,
        message: 'If this email exists in our system, check your email for the reset link',
      });
    },

    async resetPassword(ctx: Context) {
      const body = bodyOf(ctx);
      const queryToken = typeof ctx.query['token'] === 'string' ? ctx.query['token'] : '';
      const bodyToken = optionalString(body, 'token');
      const token = isNonEmpty(bodyToken) ? bodyToken : queryToken;
      const newPassword = requireString(body, 'newPassword');

      const user =
        token === ''
          ? null
          : ((await strapi.db
              .query(USER_UID)
              .findOne({ where: { resetPasswordToken: token } })) as UpUser | null);
      if (!user) {
        throw new BetterAuthError(400, 'INVALID_TOKEN', 'Invalid token');
      }

      await shim.validateNewPassword(newPassword);
      await shim.setPassword(user, newPassword, { resetPasswordToken: null });

      // Better Auth's `revokeSessionsOnPasswordReset`, which the end-users plugin turns on.
      await shim.revokeOtherSessions(user.id);

      sendJson(ctx, { status: true });
    },

    async changePassword(ctx: Context) {
      const session = await requireSession(ctx);
      const body = bodyOf(ctx);
      const currentPassword = requireString(body, 'currentPassword');
      const newPassword = requireString(body, 'newPassword');

      const user = (await strapi.db
        .query(USER_UID)
        .findOne({ where: { id: session.user.id } })) as UpUser | null;

      if (!user || !(await shim.checkPassword(user, currentPassword))) {
        throw new BetterAuthError(400, 'INVALID_PASSWORD', 'Invalid password');
      }

      await shim.validateNewPassword(newPassword);
      await shim.setPassword(user, newPassword);

      const updated = (await shim.findUser(user.id)) ?? session.user;

      // Better Auth: other sessions survive unless asked, and then the caller gets a new one.
      if (body['revokeOtherSessions'] !== true) {
        sendJson(ctx, { token: null, user: shim.toUser(updated) });
        return;
      }

      await shim.revokeOtherSessions(user.id);
      const { token } = await shim.createSession(ctx, updated);
      shim.sendToken(ctx, token);

      sendJson(ctx, { token, user: shim.toUser(updated) });
    },

    async sendVerificationEmail(ctx: Context) {
      const body = bodyOf(ctx);
      const given = optionalString(body, 'email');
      let email = isNonEmpty(given) ? given : null;

      if (email === null) {
        const session = await shim.resolveSession(ctx);
        email = session?.user.email ?? null;
      }

      if (email === null) {
        throw new BetterAuthError(400, 'VALIDATION_ERROR', 'email is required');
      }

      await runUsersPermissions(ctx, 'sendEmailConfirmation', { email: email.toLowerCase() });

      sendJson(ctx, { status: true });
    },

    async verifyEmail(ctx: Context) {
      const token = typeof ctx.query['token'] === 'string' ? ctx.query['token'] : '';
      const callbackURL = shim.resolveRedirect(ctx.query['callbackURL']);

      const refuse = () => {
        if (callbackURL !== null) {
          const url = new URL(callbackURL);
          url.searchParams.set('error', 'INVALID_TOKEN');
          ctx.redirect(url.toString());
          return;
        }
        throw new BetterAuthError(401, 'INVALID_TOKEN', 'Invalid token');
      };

      // A change-email link: the change is in the token.
      const change =
        token === '' ? null : readEmailChange(shim.verifyLinkToken('change-email', token));

      let user: UpUser | null;
      if (change) {
        user = (await strapi.db
          .query(USER_UID)
          .findOne({ where: { documentId: change.sub } })) as UpUser | null;
        // Used once: the token names the email it changes from.
        if (user?.email !== change.email) {
          refuse();
          return;
        }
        const taken = await strapi.db.query(USER_UID).count({ where: { email: change.updateTo } });
        if (taken > 0) {
          refuse();
          return;
        }
        await shim
          .upService('user')
          .edit(user.id, { email: change.updateTo, confirmed: true, confirmationToken: null });
      } else {
        // U&P's confirmation token, from the email U&P sends.
        user =
          token === ''
            ? null
            : ((await strapi.db
                .query(USER_UID)
                .findOne({ where: { confirmationToken: token } })) as UpUser | null);
        if (!user) {
          refuse();
          return;
        }
        await shim.upService('user').edit(user.id, { confirmed: true, confirmationToken: null });
      }

      if (callbackURL !== null) {
        ctx.redirect(callbackURL);
        return;
      }

      const updated = (await shim.findUser(user.id)) ?? user;
      sendJson(ctx, { status: true, user: shim.toUser(updated) });
    },

    async listSessions(ctx: Context) {
      const session = await requireSession(ctx);
      const stored = await shim.listLiveSessions(session.user.id);

      // `token` is the session id: an identifier for `revoke-session`, never a credential, as
      // the end-users plugin keeps tokens out of this list.
      sendJson(
        ctx,
        stored.map((entry) => shim.toSession(entry, session.user, entry.sessionId))
      );
    },

    async revokeSession(ctx: Context) {
      const session = await requireSession(ctx);
      const target = requireString(bodyOf(ctx), 'token');

      // Either a session id from `list-sessions` or a session token.
      const sessionId = shim.parseToken(target) ?? target;

      await shim.revokeSession(session.user.id, sessionId);

      if (sessionId === session.sessionId) {
        shim.clearToken(ctx);
      }

      sendJson(ctx, { status: true });
    },

    async revokeSessions(ctx: Context) {
      const session = await requireSession(ctx);
      await shim.revokeOtherSessions(session.user.id);
      shim.clearToken(ctx);

      sendJson(ctx, { status: true });
    },

    async revokeOtherSessions(ctx: Context) {
      const session = await requireSession(ctx);
      await shim.revokeOtherSessions(session.user.id, session.sessionId);

      sendJson(ctx, { status: true });
    },
  };
};
