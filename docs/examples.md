# Examples

What the shim supports, as `better-auth/client` calls. For a complete app using them, Next.js with Strapi, see [strapi-better-auth-demo](https://github.com/all1ndev/strapi-better-auth-demo). Every call returns `{ data, error }`, and `error` carries Better Auth's `code` and `status`:

```ts
const { data, error } = await authClient.signIn.email({ email, password });
if (error) {
  error.status; // 401
  error.code; // 'INVALID_EMAIL_OR_PASSWORD'
}
```

The API tests run these calls with the real client: [tests/api/better-auth-client.test.ts](../tests/api/better-auth-client.test.ts).

## The client

Cookie mode, for a browser app on a trusted origin. The cookie is `strapi.session_token`, `httpOnly`:

```ts
import { createAuthClient } from 'better-auth/react'; // or better-auth/client, /vue, /svelte, /solid
import { usernameClient } from 'better-auth/client/plugins';

export const authClient = createAuthClient({
  baseURL: 'https://cms.example.com',
  basePath: '/api/better-auth', // remove when moving to the end-users plugin
  plugins: [usernameClient()], // only for signIn.username and isUsernameAvailable
  fetchOptions: { credentials: 'include' },
});
```

Bearer mode, for a mobile app, a server or another domain. Keep the `set-auth-token` header and send it back:

```ts
let token: string | null = null; // or SecureStore, localStorage...

export const authClient = createAuthClient({
  baseURL: 'https://cms.example.com',
  basePath: '/api/better-auth',
  fetchOptions: {
    auth: { type: 'Bearer', token: () => token ?? undefined },
    onSuccess(context) {
      const issued = context.response.headers.get('set-auth-token');
      if (issued) token = issued;
    },
  },
});
```

## Email and password

```ts
// Sign-up: name becomes the Strapi username. When it's shorter than 3 characters or taken,
// the email does. With usernameClient, an explicit `username` wins.
await authClient.signUp.email({ name: 'frank', email: 'frank@example.com', password: 'Frank1234' });

// Sign-in; rememberMe: false makes the cookie last only as long as the browser session
await authClient.signIn.email({
  email: 'frank@example.com',
  password: 'Frank1234',
  rememberMe: true,
});

// Redirect after sign-in: the response is { redirect: true, url } and the client follows it
await authClient.signIn.email({ email, password, callbackURL: '/dashboard' });

// By username (usernameClient)
await authClient.signIn.username({ username: 'frank', password: 'Frank1234' });
const { data } = await authClient.isUsernameAvailable({ username: 'frank' }); // { available: false }

await authClient.signOut();
```

If email confirmation is on in Users & Permissions, `signUp.email` returns `token: null` and `signIn.email` fails with `EMAIL_NOT_VERIFIED` until the user opens the confirmation link.

## The session

```ts
const { data } = await authClient.getSession(); // null when signed out
data?.user; // { id: documentId, name: username, email, emailVerified, username, banned, ... }
data?.session; // { id, userId, token, expiresAt, ... }

// React (or the hook of your framework)
const { data: session, isPending } = authClient.useSession();
```

Sessions last 7 days and slide: a `getSession` call more than a day after the last refresh pushes the expiry back 7 days.

## The role and what it allows

`user` doesn't carry the role. Ask for it as the end-users plugin serves it:

```ts
const res = await fetch('https://cms.example.com/api/end-users/permissions/me', {
  credentials: 'include', // or headers: { Authorization: `Bearer ${token}` }
});
const { data } = await res.json();
// {
//   roles: [{ documentId: '...', name: 'Authenticated', type: 'authenticated' }],
//   routes: ['api::article.article.find', 'api::article.article.findOne', ...],
// }
```

Signed out, it answers with the Public role.

## The content API

The session works for REST and GraphQL, with the user's role:

```ts
// Cookie mode
await fetch('https://cms.example.com/api/articles', { credentials: 'include' });

// Bearer mode
await fetch('https://cms.example.com/api/articles', {
  headers: { Authorization: `Bearer ${token}` },
});
```

## Social sign-in

Google, GitHub, Microsoft, Apple and the other Users & Permissions providers:

```ts
await authClient.signIn.social({
  provider: 'google',
  callbackURL: '/dashboard', // after sign-in
  newUserCallbackURL: '/welcome', // after the first sign-in, when the account was just created
  errorCallbackURL: '/sign-in', // gets ?error=...
});
```

The browser leaves for the provider and comes back with the session cookie. To redirect yourself, pass `disableRedirect: true` and open `data.url`. A provider that isn't enabled fails with `PROVIDER_NOT_FOUND`.

## Account

```ts
// Sets the username; name, username and displayUsername all do
await authClient.updateUser({ name: 'frank-the-tank' });

// Emails a link to the new address; the email changes when the user opens it
await authClient.changeEmail({ newEmail: 'frank@new.example.com', callbackURL: '/settings' });

// Sends the Users & Permissions confirmation email again
await authClient.sendVerificationEmail({ email: 'frank@example.com' });
```

## Passwords

```ts
// Keeps the other sessions
await authClient.changePassword({ currentPassword: 'Frank1234', newPassword: 'Frank5678' });

// Signs out every other device and returns a new token for this one
await authClient.changePassword({
  currentPassword: 'Frank1234',
  newPassword: 'Frank5678',
  revokeOtherSessions: true,
});

// Forgot password: sends the Users & Permissions reset email
await authClient.requestPasswordReset({ email: 'frank@example.com' });

// On the reset page, with the token from the link (?token=...); signs out every device
const token = new URLSearchParams(window.location.search).get('token')!;
await authClient.resetPassword({ newPassword: 'Frank9999', token });
```

The reset link goes to the page set in Users & Permissions › Advanced settings, not to `redirectTo`. Change `?code=` to `?token=` in the reset email template.

## Devices

```ts
const { data: sessions } = await authClient.listSessions();

await authClient.revokeSession({ token: sessions[0].token }); // sign out one device
await authClient.revokeOtherSessions(); // every device but this one
await authClient.revokeSessions(); // every device, this one included
```

## Errors

| `code`                                    | `status` | When                                                   |
| ----------------------------------------- | -------- | ------------------------------------------------------ |
| `INVALID_EMAIL_OR_PASSWORD`               | 401      | Wrong email or password                                |
| `INVALID_USERNAME_OR_PASSWORD`            | 401      | Wrong username or password                             |
| `USER_ALREADY_EXISTS`                     | 422      | Sign-up or change-email with a taken email             |
| `USERNAME_IS_ALREADY_TAKEN`               | 422      | `updateUser` with a taken username                     |
| `EMAIL_NOT_VERIFIED`                      | 403      | Sign-in before the email confirmation                  |
| `BANNED_USER`                             | 403      | The user is blocked in Strapi                          |
| `PASSWORD_TOO_SHORT`, `PASSWORD_TOO_LONG` | 400      | Outside the password length limits                     |
| `INVALID_PASSWORD`                        | 400      | `changePassword` with a wrong current password         |
| `INVALID_TOKEN`                           | 400      | `resetPassword` with an unknown or used token          |
| `PROVIDER_NOT_FOUND`                      | 404      | Social sign-in with a provider that isn't enabled      |
| `TOO_MANY_REQUESTS`                       | 429      | Rate limit on the sign-in, sign-up and password routes |
