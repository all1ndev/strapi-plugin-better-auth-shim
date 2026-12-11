import type { Core } from '@strapi/types';

import config from './config.ts';
import controllers from './controllers/index.ts';
import routes from './routes/index.ts';
import rateLimit from './middlewares/rate-limit.ts';
import { createCookieBridge } from './middlewares/cookie-bridge.ts';
import { createStrategy } from './strategy.ts';
import { verifyIdToken } from './utils/apple.ts';
import { createShim } from './utils/shim.ts';
import { isNonEmpty } from './utils/strings.ts';

const register = ({ strapi }: { strapi: Core.Strapi }) => {
  // Registered after U&P's strategy (U&P is registered first): see `strategy.ts`.
  strapi.auth.register('content-api', createStrategy(strapi));

  // Apple in U&P's providers: listed in the admin settings, and its users created by U&P's
  // `providers.connect`, with U&P's rules. The shim runs the OAuth flow (see `socialStart`).
  createShim(strapi)
    .upService('providers-registry')
    .add('apple', {
      enabled: false,
      icon: 'apple',
      grantConfig: {
        key: '',
        secret: '',
        callback: `${strapi.config.get<string>('server.url')}${strapi.config.get<string>('api.rest.prefix')}/better-auth/callback/apple`,
        scope: ['name', 'email'],
      },
      async authCallback({
        providers,
        grantResponse,
      }: {
        providers: Partial<Record<string, { key?: string }>>;
        grantResponse?: { id_token?: string };
      }) {
        const clientId = providers['apple']?.key;
        if (!isNonEmpty(grantResponse?.id_token) || !isNonEmpty(clientId)) {
          throw new Error('Apple authentication requires a completed OAuth session');
        }
        const { email } = await verifyIdToken(grantResponse.id_token, {
          clientId,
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
