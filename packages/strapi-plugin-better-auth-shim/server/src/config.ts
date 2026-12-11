import type { AppleConfig } from './utils/apple';

export interface CookieConfig {
  /** Same name as the upstream end-users plugin. */
  name: string;
  /** Set it to share the cookie across subdomains, e.g. `.example.com`. */
  domain?: string;
  path: string;
  sameSite: 'lax' | 'strict' | 'none';
  /** Defaults to `true` in production. */
  secure?: boolean;
}

export interface Config {
  /** Origins allowed to send the session cookie and to be redirected to. `server.url` is always trusted. */
  trustedOrigins: string[];
  cookie: CookieConfig;
  /** Better Auth's `session` options, with its defaults (and the end-users plugin's). */
  session: {
    /** Seconds a session lives without being used. */
    expiresIn: number;
    /** Seconds after which using a session pushes its expiry back to `expiresIn`. */
    updateAge: number;
  };
  /** Better Auth's `emailAndPassword` limits. U&P's 72-byte bcrypt limit applies too. */
  password: {
    minLength: number;
    maxLength: number;
  };
  /**
   * Sign in with Apple. Its client id (the Services ID) and the enable switch are in the U&P
   * providers settings, like other providers. The signing key stays in the config: read it from
   * the environment.
   */
  apple: AppleConfig;
  /** Seconds a change-email verification link stays valid. */
  changeEmailExpiresIn: number;
  rateLimit: {
    enabled: boolean;
    /** Window in milliseconds. */
    interval: number;
    /** Requests per window, per route and IP. */
    max: number;
  };
}

const defaultConfig: Config = {
  trustedOrigins: [],
  cookie: {
    name: 'strapi.session_token',
    path: '/',
    sameSite: 'lax',
  },
  session: {
    expiresIn: 7 * 24 * 60 * 60,
    updateAge: 24 * 60 * 60,
  },
  password: {
    minLength: 8,
    maxLength: 128,
  },
  apple: {},
  changeEmailExpiresIn: 60 * 60,
  rateLimit: {
    enabled: true,
    interval: 60_000,
    max: 10,
  },
};

export default {
  default: defaultConfig,
  validator(config: Config) {
    if (!Array.isArray(config.trustedOrigins)) {
      throw new Error('better-auth-shim: `trustedOrigins` must be an array of origins');
    }

    config.trustedOrigins.forEach((origin) => {
      try {
        // eslint-disable-next-line no-new
        new URL(origin);
      } catch {
        throw new Error(`better-auth-shim: trusted origin "${origin}" is not a valid URL`);
      }
    });

    if (!['lax', 'strict', 'none'].includes(config.cookie?.sameSite)) {
      throw new Error('better-auth-shim: `cookie.sameSite` must be lax, strict or none');
    }
  },
};
