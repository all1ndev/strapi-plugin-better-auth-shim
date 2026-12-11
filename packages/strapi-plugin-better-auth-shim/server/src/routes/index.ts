const RATE_LIMITED = { middlewares: ['plugin::better-auth-shim.rateLimit'] };

const route = (
  method: 'GET' | 'POST',
  path: string,
  handler: string,
  config: { middlewares?: string[] } = {}
) => ({
  method,
  path,
  handler,
  // The shim resolves the session itself: a missing or invalid one is not an error on
  // `get-session` or `sign-out`, and the content API permissions don't apply to auth endpoints.
  config: { auth: false as const, prefix: '', ...config },
});

/** Better Auth's endpoint paths, under `/api/better-auth` instead of `/api/auth`. */
export default {
  'content-api': {
    type: 'content-api',
    routes: [
      route('POST', '/better-auth/sign-up/email', 'auth.signUpEmail', RATE_LIMITED),
      route('POST', '/better-auth/sign-in/email', 'auth.signInEmail', RATE_LIMITED),
      route('POST', '/better-auth/sign-in/username', 'auth.signInUsername', RATE_LIMITED),
      route('POST', '/better-auth/is-username-available', 'auth.isUsernameAvailable', RATE_LIMITED),
      route('POST', '/better-auth/sign-out', 'auth.signOut'),
      route('POST', '/better-auth/update-user', 'auth.updateUser'),
      route('POST', '/better-auth/change-email', 'auth.changeEmail', RATE_LIMITED),
      route('GET', '/better-auth/get-session', 'auth.getSession'),
      route('POST', '/better-auth/sign-in/social', 'auth.signInSocial'),
      route('GET', '/better-auth/social/:provider', 'auth.socialStart'),
      route('GET', '/better-auth/callback/:provider', 'auth.socialCallback'),
      // Apple posts its callback (`response_mode=form_post`)
      route('POST', '/better-auth/callback/:provider', 'auth.socialFormPost'),
      route(
        'POST',
        '/better-auth/request-password-reset',
        'auth.requestPasswordReset',
        RATE_LIMITED
      ),
      route('POST', '/better-auth/reset-password', 'auth.resetPassword', RATE_LIMITED),
      route('POST', '/better-auth/change-password', 'auth.changePassword', RATE_LIMITED),
      route(
        'POST',
        '/better-auth/send-verification-email',
        'auth.sendVerificationEmail',
        RATE_LIMITED
      ),
      route('GET', '/better-auth/verify-email', 'auth.verifyEmail'),
      route('GET', '/better-auth/list-sessions', 'auth.listSessions'),
      route('POST', '/better-auth/revoke-session', 'auth.revokeSession'),
      route('POST', '/better-auth/revoke-sessions', 'auth.revokeSessions'),
      route('POST', '/better-auth/revoke-other-sessions', 'auth.revokeOtherSessions'),
      // Same path as the upstream end-users plugin.
      route('GET', '/end-users/permissions/me', 'permissions.me'),
    ],
  },
};
