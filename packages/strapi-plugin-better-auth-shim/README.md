# @all1ndev/strapi-plugin-better-auth-shim

Use [`better-auth/client`](https://better-auth.com) in a frontend today, against Users & Permissions. The plugin serves the Better Auth endpoints under `/api/better-auth`. When the end-users plugin (Better Auth based, at `/api/auth`) replaces Users & Permissions, remove the plugin and the client's `basePath`.

How it works: [docs/architecture.md](https://github.com/all1ndev/strapi-plugin-better-auth-shim/blob/main/docs/architecture.md). Client examples for everything it supports: [docs/examples.md](https://github.com/all1ndev/strapi-plugin-better-auth-shim/blob/main/docs/examples.md). A full app, Next.js with Strapi: [strapi-better-auth-demo](https://github.com/all1ndev/strapi-better-auth-demo).

```bash
npm install @all1ndev/strapi-plugin-better-auth-shim
```

Needs Strapi `^5.66.0` with `@strapi/plugin-users-permissions` and `@strapi/utils` (peer dependencies: list them in the app's dependencies with a package manager that doesn't install peers), on Node 24. The package is ESM only: Strapi loads it with `require()`, which works for ES modules on Node 24.

## Setup

```js
// config/plugins.js
module.exports = {
  'better-auth-shim': {
    config: {
      trustedOrigins: ['https://app.example.com'], // frontend origins; server.url is always trusted
      // cookie: { name: 'strapi.session_token', domain: '.example.com', sameSite: 'lax', secure: true },
      // session: { expiresIn: 604800, updateAge: 86400 }, // seconds: Better Auth's defaults
      // password: { minLength: 8, maxLength: 128 }, // plus U&P's 72-byte bcrypt limit
      // Sign in with Apple: the Services ID and the switch are in Users & Permissions › Providers
      // apple: { teamId: env('APPLE_TEAM_ID'), keyId: env('APPLE_KEY_ID'), privateKey: env('APPLE_PRIVATE_KEY') },
      // changeEmailExpiresIn: 3600, // seconds a change-email link stays valid
      // rateLimit: { enabled: true, interval: 60000, max: 10 },
    },
  },
};
```

- Set `server.url` to Strapi's public URL.
- CORS (`config/middlewares.js`, `strapi::cors`): the frontend origin, `credentials: true` for cookie mode.
- For social sign-in, set each provider's redirect URL (Users & Permissions › Providers) to `<server.url>/api/better-auth/callback/<provider>`. That URL is also the redirect URI to register with Apple.
- Change-email and Apple don't change the database schema: a change-email link carries the change in a signed token, and Apple users are U&P users with the provider `apple`.
- For password resets, set the reset page URL (Advanced settings) to the frontend page, and change the reset email template from `?code=` to `?token=`. Better Auth's `resetPassword` sends `token`.
- Users & Permissions can run in either JWT mode: the shim has its own session tokens.

## Client

```ts
import { createAuthClient } from 'better-auth/react';
import { usernameClient } from 'better-auth/client/plugins';

export const authClient = createAuthClient({
  baseURL: 'https://cms.example.com', // Strapi's URL; from env, use NEXT_PUBLIC_ or VITE_ variables
  basePath: '/api/better-auth', // remove when moving to the end-users plugin
  plugins: [usernameClient()], // optional: sign-in by username
  fetchOptions: { credentials: 'include' }, // cookie mode; or Bearer: store `set-auth-token`
});
```

Content API requests: send the cookie (`credentials: 'include'`), or `Authorization: Bearer <token>` with the `set-auth-token` value.

## Endpoints

`sign-up/email`, `sign-in/email`, `sign-in/username`, `is-username-available`, `sign-out`, `get-session`, `update-user`, `change-email`, `sign-in/social`, `request-password-reset`, `reset-password`, `change-password`, `send-verification-email`, `verify-email`, `list-sessions`, `revoke-session`, `revoke-sessions` and `revoke-other-sessions`. Also `GET /api/end-users/permissions/me` for the user's role.

They follow Better Auth's behaviour: session tokens in its `id.signature` format, sliding expiry, `rememberMe`, `revokeOtherSessions` on password change, every session revoked on password reset, and its error codes.

## Limits

These come from Users & Permissions:

- Users have one name, the username: `update-user` sets it from `name` or `username`. There is no user image.
- `change-email` always sends a verification link to the new address. Only email and password accounts can change their email, because U&P looks up social accounts by email and provider.
- After social sign-in, the session is only in the cookie. Better Auth works the same way without its one-time-token plugin.
- Two-factor is not supported: U&P has nowhere to store its secrets.
