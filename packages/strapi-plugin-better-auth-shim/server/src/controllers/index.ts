import type { Context } from 'koa';
import type { Core } from '@strapi/types';

import auth from './auth.ts';
import permissions from './permissions.ts';
import { withBetterAuthErrors } from '../utils/errors.ts';

type Actions = Record<string, (ctx: Context) => void | Promise<void>>;

const withErrors =
  (factory: (deps: { strapi: Core.Strapi }) => Actions) => (deps: { strapi: Core.Strapi }) =>
    Object.fromEntries(
      Object.entries(factory(deps)).map(([name, action]) => [name, withBetterAuthErrors(action)])
    );

export default {
  auth: withErrors(auth),
  permissions: withErrors(permissions),
};
