# How the shim works

## Purpose

`@all1ndev/strapi-plugin-better-auth-shim` lets a frontend use `better-auth/client` with a Strapi app that authenticates end users with [Users & Permissions](https://docs.strapi.io/cms/features/users-permissions). It serves the Better Auth endpoints under `/api/better-auth`. Every account rule stays in Users & Permissions: registration settings, email confirmation, roles, providers, password rules and emails. The plugin does not change Users & Permissions and does not use its `/api/auth` routes.

The plugin is temporary. The end-users plugin, a Better Auth based successor to Users & Permissions, serves the same contract under `/api/auth`. A frontend moves to it by removing `basePath: '/api/better-auth'` from its client.

## Key concepts

### Sessions

A shim session is a row of the core session manager, with the origin `users-permissions`. So U&P's session routes list it, and deleting the row (sign-out, revocation, deleting the user) revokes it. The plugin doesn't depend on U&P's `jwtManagement` mode: it never uses U&P's JWTs.

The token follows Better Auth's format: `<sessionId>.<HMAC-SHA256 of sessionId>`, base64url. The key is derived from the U&P `jwtSecret`, or from `admin.auth.secret` when that is unset. The plugin sets the row's `expiresAt` to `session.expiresIn` from now and clears `absoluteExpiresAt`. A session used `session.updateAge` after its last extension gets `expiresIn` again. The token stays the same, and the cookie is sent again with the new expiry. The defaults are Better Auth's: 7 days and 1 day. A U&P access or refresh token is not a shim token.

Each response that issues a token sends it twice: in the `set-auth-token` header for Bearer clients, and in the httpOnly cookie `strapi.session_token` for cookie clients. `Access-Control-Expose-Headers` names the header. With `rememberMe: false`, the cookie has no expiry.

### Content API authentication

[`server/src/strategy.ts`](../packages/strapi-plugin-better-auth-shim/server/src/strategy.ts) is a `content-api` strategy, registered after the U&P strategy. The core auth service tries strategies in order. U&P answers "not authenticated" for a Bearer token that is not an access token, so the shim strategy gets the token next. It builds the same ability as U&P, from the permissions of the user's role, and sets `ctx.state.user` and `ctx.state.session`. U&P routes that read them, such as `/api/users/me`, work with shim tokens.

A request without an `Authorization` header gets the Public role from U&P before the shim strategy runs. The cookie bridge ([`server/src/middlewares/cookie-bridge.ts`](../packages/strapi-plugin-better-auth-shim/server/src/middlewares/cookie-bridge.ts)) copies the cookie into the header first. It applies only to the REST prefix (not `/api/better-auth`) and `/graphql`. It also checks origins. A cookie is used when the request's `Origin` is trusted, or when the request has no `Origin` and is a `GET`. A cookie on any other method needs a trusted `Origin` or `Referer`. `server.url` and the `trustedOrigins` config are trusted.

### Endpoints

[`server/src/controllers/auth.ts`](../packages/strapi-plugin-better-auth-shim/server/src/controllers/auth.ts) implements the endpoints:

- Native in the plugin:
  - sign-in by email or username, sign-out and get-session;
  - change and reset password: they validate passwords with Better Auth's length limits, U&P's 72-byte bcrypt limit and U&P's `validationRules.validatePassword`, and save them through U&P's `user.edit`;
  - `update-user`, verify-email, and the session list and revocation;
  - `change-email`: it emails a link to the new address. The link holds an HS256 token (`purpose: change-email`, the user, its current email and the new one), signed with the session key. `verify-email` makes the change when it gets that token, if the user still has the email the token names, so a link works once. Nothing is stored before.
- Delegated to the U&P `auth` controller: sign-up, forgot password and sending the confirmation email. The plugin calls the U&P action on the same request with a U&P-shaped body, so U&P settings and validation apply, then reshapes the response. In refresh mode, U&P signs the new user in: the plugin revokes that session and issues its own.
- Errors use the Better Auth shape `{ code, message }` ([`server/src/utils/errors.ts`](../packages/strapi-plugin-better-auth-shim/server/src/utils/errors.ts)). U&P messages that have a Better Auth equivalent get its code.

Users are returned with `id` = `documentId`, `name` = username and `emailVerified` = `confirmed`, as the end-users plugin returns them. Sign-up stores `username` if given, else `name` when it has 3 characters or more and is free, else the email, lowercased, as the username. `GET /api/end-users/permissions/me` returns `{ data: { roles, routes } }` at the end-users path. The end-users plugin also returns `subjects`. The shim leaves it out because it needs `permissions.describe`, which this branch doesn't have.

### Social sign-in

The shim reuses U&P's OAuth flow (`/api/connect/:provider`), so the redirect URIs registered with the providers don't change. The redirect URL of each provider in the U&P settings must be `<server.url>/api/better-auth/callback/<provider>`:

1. `POST /sign-in/social` checks the redirect targets against the trusted origins and returns the URL of `GET /social/:provider`.
2. That route saves the targets in the koa session and redirects to `/api/connect/:provider`.
3. U&P runs the provider round trip and redirects to the shim callback, with the grant response in the session.
4. The callback calls the U&P `providers` service `connect`, sets the session cookie and redirects to `callbackURL`. A new user goes to `newUserCallbackURL`.

Apple is not in U&P, and its flow is not one U&P's OAuth code handles. The plugin adds `apple` to the U&P `providers-registry` in `register`, so it shows in the providers settings (switch and Services ID) and `providers.connect` creates its users with U&P's rules. The plugin runs the OAuth flow itself ([`server/src/utils/apple.ts`](../packages/strapi-plugin-better-auth-shim/server/src/utils/apple.ts)):

1. The start route sends the browser to Apple with `response_mode=form_post`, a state and a nonce, both kept in the koa session.
2. Apple posts the code to the shim callback from its own site, so the browser sends no SameSite=Lax cookie. The POST route answers with a 303 to the same URL as a GET, which carries the cookie, as Better Auth does.
3. The callback checks the state, exchanges the code with a client secret signed in ES256 with the configured key, and checks the id token against Apple's JWKS: signature, issuer, audience, nonce, and a verified email.

No token is handed to Bearer clients after the redirect, as in the end-users plugin. Social sign-in needs cookie mode, so the frontend must be on the same site as Strapi.

## Related

- [Users & Permissions](https://docs.strapi.io/cms/features/users-permissions): every account rule, and the actions the shim delegates to.
- The end-users plugin: [strapi/strapi#28503](https://github.com/strapi/strapi/pull/28503), the Better Auth based successor to Users & Permissions whose contract the shim copies.
- Tests: [`tests/api/`](../tests/api/), including one that drives `better-auth/client`. [`scripts/start-app.cjs`](../scripts/start-app.cjs) fakes GitHub's and Apple's endpoints.
