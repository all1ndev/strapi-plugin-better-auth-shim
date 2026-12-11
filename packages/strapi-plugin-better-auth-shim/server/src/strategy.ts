import type { Context } from 'koa';
import type { Core, Modules } from '@strapi/types';

import { errors } from './strapi.ts';
import { createShim, type UpUser } from './utils/shim.ts';

type ContentApiAbility = Awaited<
  ReturnType<Core.Strapi['contentAPI']['permissions']['engine']['generateAbility']>
>;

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
    if (token === null) {
      return { authenticated: false };
    }

    const verified = await shim.verifyToken(token).catch(() => null);
    if (!verified) {
      return { authenticated: false };
    }

    const user = await shim.findUser(verified.stored.userId);
    if (!user || (await shim.userRefusal(user)) !== null) {
      return { error: 'Invalid credentials' };
    }

    const permissionService = shim.upService('permission');
    const permissions = ((await permissionService.findRolePermissions(user.role?.id)) ?? []).map(
      (permission) => permissionService.toContentAPIPermission(permission)
    );

    const ability = await strapi.contentAPI.permissions.engine.generateAbility(permissions);

    ctx.state['user'] = user;
    // U&P's refresh-mode endpoints (`/auth/sessions`) read the current session from here.
    ctx.state['session'] = { id: verified.stored.sessionId };

    return { authenticated: true, credentials: user, ability };
  };

  const verify = (
    auth: Modules.Auth.AuthenticationInfo<UpUser, ContentApiAbility>,
    config: Modules.Auth.StrategyVerifyConfig
  ) => {
    const { credentials: user, ability } = auth;

    if (config.scope === undefined || config.scope === '') {
      if (user === undefined) {
        throw new errors.UnauthorizedError();
      }
      return;
    }

    if (ability === null) {
      throw new errors.UnauthorizedError();
    }

    // Content API rules have no subject: U&P calls `can` with the action alone, which Strapi's
    // CASL types don't allow.
    const can = ability.can.bind(ability) as (action: string) => boolean;

    // As U&P: a hole in a route's scopes is refused, as `ability.can` throws on a nullish action.
    const scopes: unknown[] = Array.isArray(config.scope) ? config.scope : [config.scope];
    const allowed = scopes.every((scope) => typeof scope === 'string' && can(scope));

    if (!allowed) {
      throw new errors.ForbiddenError();
    }
  };

  return { name: 'better-auth-shim', authenticate, verify };
};
