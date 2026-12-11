import type { Context } from 'koa';
import type { Core } from '@strapi/types';
import { errors } from '@strapi/utils';

import { createShim } from './utils/shim';

interface Ability {
  can: (action: string) => boolean;
}

/**
 * A content API auth strategy for the shim's session tokens, registered after Users &
 * Permissions'. U&P's strategy answers "not authenticated" for a Bearer token it can't verify, so
 * the core auth service tries this one next. It builds the same ability as U&P: the permissions of the user's role.
 *
 * The cookie reaches it as a Bearer header, set by the `cookie-bridge` middleware.
 */
export const createStrategy = (strapi: Core.Strapi) => {
  const shim = createShim(strapi);

  const authenticate = async (ctx: Context) => {
    const token = shim.readBearer(ctx);
    if (!token) {
      return { authenticated: false };
    }

    const verified = await shim.verifyToken(token).catch(() => null);
    if (!verified) {
      return { authenticated: false };
    }

    const user = await shim.findUser(verified.stored.userId);
    if (!user || (await shim.userRefusal(user))) {
      return { error: 'Invalid credentials' };
    }

    const permissionService = shim.upService('permission');
    const permissions = ((await permissionService.findRolePermissions(user.role?.id)) ?? []).map(
      (permission: { action: string }) => permissionService.toContentAPIPermission(permission)
    );

    const ability = await strapi.contentAPI.permissions.engine.generateAbility(permissions);

    ctx.state.user = user;
    // U&P's refresh-mode endpoints (`/auth/sessions`) read the current session from here.
    ctx.state.session = { id: verified.stored.sessionId };

    return { authenticated: true, credentials: user, ability };
  };

  const verify = async (
    auth: { credentials?: unknown; ability?: Ability | null },
    config: { scope?: string | string[] }
  ) => {
    const { credentials: user, ability } = auth;

    if (!config.scope) {
      if (!user) {
        throw new errors.UnauthorizedError();
      }
      return;
    }

    if (!ability) {
      throw new errors.UnauthorizedError();
    }

    const scopes = Array.isArray(config.scope) ? config.scope : [config.scope];
    const allowed = Array.from(scopes).every(
      (scope) => scope !== undefined && scope !== null && ability.can(scope)
    );

    if (!allowed) {
      throw new errors.ForbiddenError();
    }
  };

  return { name: 'better-auth-shim', authenticate, verify };
};
