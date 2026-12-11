import type { Context } from 'koa';

/**
 * Better Auth answers errors as `{ code, message }` with the HTTP status; its client exposes them
 * as `error.code`, `error.message` and `error.status`.
 */
export class BetterAuthError extends Error {
  status: number;

  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'BetterAuthError';
    this.status = status;
    this.code = code;
  }
}

export const unauthorized = () => new BetterAuthError(401, 'UNAUTHORIZED', 'Unauthorized');

/** U&P messages that have a Better Auth equivalent. */
const KNOWN_MESSAGES: Record<string, [number, string]> = {
  'Invalid identifier or password': [401, 'INVALID_EMAIL_OR_PASSWORD'],
  'Your account email is not confirmed': [403, 'EMAIL_NOT_VERIFIED'],
  'Your account has been blocked by an administrator': [403, 'BANNED_USER'],
  'Email or Username are already taken': [422, 'USER_ALREADY_EXISTS'],
  'Email is already taken.': [422, 'USER_ALREADY_EXISTS'],
  'Incorrect code provided': [400, 'INVALID_TOKEN'],
  'Invalid token': [400, 'INVALID_TOKEN'],
  'The provided current password is invalid': [400, 'INVALID_PASSWORD'],
  'Your new password must be different than your current password': [400, 'INVALID_PASSWORD'],
  'Already confirmed': [400, 'EMAIL_ALREADY_VERIFIED'],
  'User blocked': [403, 'BANNED_USER'],
  'Register action is currently disabled': [403, 'SIGN_UP_DISABLED'],
  'This provider is disabled': [400, 'PROVIDER_NOT_FOUND'],
};

const STATUS_BY_NAME: Record<string, number> = {
  ValidationError: 400,
  ApplicationError: 400,
  UnauthorizedError: 401,
  ForbiddenError: 403,
  NotFoundError: 404,
  RateLimitError: 429,
};

const toCode = (name: string) =>
  name
    .replace(/Error$/, '')
    .replace(/([a-z])([A-Z])/g, '$1_$2')
    .toUpperCase() || 'BAD_REQUEST';

export const toBetterAuthError = (error: unknown): BetterAuthError | null => {
  if (error instanceof BetterAuthError) {
    return error;
  }

  if (!(error instanceof Error)) {
    return null;
  }

  const known = KNOWN_MESSAGES[error.message];
  if (known) {
    return new BetterAuthError(known[0], known[1], error.message);
  }

  const { status: ownStatus } = error as Error & { status?: unknown };
  const status =
    STATUS_BY_NAME[error.name] ?? (typeof ownStatus === 'number' ? ownStatus : undefined);

  if (!status || status >= 500) {
    return null;
  }

  if (status === 429) {
    return new BetterAuthError(429, 'TOO_MANY_REQUESTS', error.message || 'Too many requests');
  }

  return new BetterAuthError(status, toCode(error.name), error.message);
};

type Handler = (ctx: Context) => Promise<void>;

/** Runs a handler and answers its client errors in Better Auth's shape. Server errors go on to Strapi. */
export const withBetterAuthErrors =
  (handler: Handler): Handler =>
  async (ctx) => {
    try {
      await handler(ctx);
    } catch (error) {
      const mapped = toBetterAuthError(error);
      if (!mapped) {
        throw error;
      }

      ctx.status = mapped.status;
      ctx.body = { code: mapped.code, message: mapped.message };
    }
  };
