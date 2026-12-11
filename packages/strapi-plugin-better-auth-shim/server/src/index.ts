import type { Core } from '@strapi/types';

import config from './config';
import controllers from './controllers';
import routes from './routes';
import rateLimit from './middlewares/rate-limit';
import { createCookieBridge } from './middlewares/cookie-bridge';
import { createStrategy } from './strategy';
import { verifyIdToken } from './utils/apple';

const register = ({ strapi }: { strapi: Core.Strapi }) => {
  // Registered after U&P's strategy (U&P is registered first): see `strategy.ts`.
  strapi.get('auth').register('content-api', createStrategy(strapi));

  // Apple in U&P's providers: listed in the admin settings, and its users created by U&P's
  // `providers.connect`, with U&P's rules. The shim runs the OAuth flow (see `socialStart`).
  strapi
    .plugin('users-permissions')
    .service('providers-registry')
    .add('apple', {
      enabled: false,
      icon: 'apple',
      grantConfig: {
        key: '',
        secret: '',
        callback: `${strapi.config.get('server.url')}${strapi.config.get('api.rest.prefix')}/better-auth/callback/apple`,
        scope: ['name', 'email'],
      },
      async authCallback({
        providers,
        grantResponse,
      }: {
        providers: Record<string, { key?: string }>;
        grantResponse?: { id_token?: string };
      }) {
        if (!grantResponse?.id_token || !providers.apple?.key) {
          throw new Error('Apple authentication requires a completed OAuth session');
        }
        const { email } = await verifyIdToken(grantResponse.id_token, {
          clientId: providers.apple.key,
        });
        return { email };
      },
    });
};

const bootstrap = ({ strapi }: { strapi: Core.Strapi }) => {
  // Before the router, which Strapi mounts once every bootstrap ran.
  strapi.server.use(createCookieBridge(strapi));
};

export default () => ({
  register,
  bootstrap,
  config,
  controllers,
  routes,
  middlewares: { rateLimit },
});
