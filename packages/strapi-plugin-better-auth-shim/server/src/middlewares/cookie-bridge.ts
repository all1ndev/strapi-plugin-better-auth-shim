import type { Context, Next } from 'koa';
import type { Core } from '@strapi/types';

import { createShim } from '../utils/shim.ts';

/**
 * Content API requests that carry the session cookie and no `Authorization` header get the cookie
 * as a Bearer token, so the auth strategies see it. U&P's strategy grants the Public role to any
 * request without a header, before the shim's strategy runs: without this, a cookie session would
 * never be read.
 *
 * Only for the REST prefix and `/graphql`, never the admin, and only when the cookie may be used
 * from the request's origin.
 */
export const createCookieBridge = (strapi: Core.Strapi) => {
  const shim = createShim(strapi);

  return async (ctx: Context, next: Next) => {
    const prefix = shim.apiPrefix();
    const isContentApi =
      ctx.path === '/graphql' ||
      ((ctx.path === prefix || ctx.path.startsWith(`${prefix}/`)) &&
        !ctx.path.startsWith(`${prefix}/better-auth/`));

    if (isContentApi && !ctx.get('authorization')) {
      const token = shim.readCookie(ctx);
      if (token !== null && shim.isCookieRequestAllowed(ctx)) {
        ctx.request.headers.authorization = `Bearer ${token}`;
      }
    }

    await next();
  };
};
