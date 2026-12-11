import type { Core } from '@strapi/types';

import auth from './auth';
import permissions from './permissions';
import { withBetterAuthErrors } from '../utils/errors';

type Actions = Record<string, (ctx: any) => Promise<void>>;

const withErrors =
  <T extends (deps: { strapi: Core.Strapi }) => Actions>(factory: T) =>
  (deps: { strapi: Core.Strapi }) =>
    Object.fromEntries(
      Object.entries(factory(deps)).map(([name, action]) => [name, withBetterAuthErrors(action)])
    );

export default {
  auth: withErrors(auth),
  permissions: withErrors(permissions),
};
