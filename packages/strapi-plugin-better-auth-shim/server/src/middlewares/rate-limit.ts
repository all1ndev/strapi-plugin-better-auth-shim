import type { Context, Next } from 'koa';
import type { Core } from '@strapi/types';

import { createShim } from '../utils/shim';

/**
 * Per route and IP, never per body field: a key holding `body.email` would let a caller get a new
 * bucket per request by changing that field (the reason for U&P's `ROUTES_WITHOUT_IDENTIFIER`).
 */
export default (_config: unknown, { strapi }: { strapi: Core.Strapi }) => {
  const shim = createShim(strapi);

  return async (ctx: Context, next: Next) => {
    const { enabled, interval, max } = shim.config('rateLimit');
    if (!enabled) {
      return next();
    }

    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const { RateLimit } = require('koa2-ratelimit');

    const path = ctx.path.toLowerCase().replace(/\/+$/, '');

    return RateLimit.middleware({
      interval,
      max,
      prefixKey: `better-auth-shim:${path}:${ctx.request.ip}`,
      // Answered in Better Auth's error shape, like the shim's handlers.
      handler(limited: Context) {
        limited.status = 429;
        limited.body = { code: 'TOO_MANY_REQUESTS', message: 'Too many requests' };
      },
    })(ctx, next);
  };
};
