import type { Context } from 'koa';
import type { Core } from '@strapi/types';

import { createShim, ROLE_UID, type UpPermission, type UpRole } from '../utils/shim.ts';

export default ({ strapi }: { strapi: Core.Strapi }) => {
  const shim = createShim(strapi);

  return {
    /**
     * `GET /api/end-users/permissions/me`, as the upstream end-users plugin answers it:
     * `{ data: { roles, routes } }`, `routes` being the content API actions the role allows.
     * The upstream `subjects` map needs `permissions.describe`, which develop doesn't have.
     */
    async me(ctx: Context) {
      const session = await shim.resolveSession(ctx);

      const role = session
        ? (session.user.role ?? null)
        : ((await strapi.db
            .query(ROLE_UID)
            .findOne({ where: { type: 'public' } })) as UpRole | null);

      const permissions: UpPermission[] = role
        ? ((await shim.upService('permission').findRolePermissions(role.id)) ?? [])
        : [];

      ctx.set('cache-control', 'private, no-store');
      ctx.body = {
        data: {
          roles: role ? [{ documentId: role.documentId, name: role.name, type: role.type }] : [],
          routes: permissions.map(({ action }) => action).sort(),
        },
      };
    },
  };
};
