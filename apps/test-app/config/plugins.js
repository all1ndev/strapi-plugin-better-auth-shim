'use strict';

module.exports = ({ env }) => ({
  'users-permissions': {
    config: {
      jwtSecret: env('JWT_SECRET', 'test-jwt-secret'),
      // The shim works with either mode: the tests run both
      jwtManagement: env('UP_JWT_MANAGEMENT', 'legacy-support'),
    },
  },
  'better-auth-shim': {
    config: {
      trustedOrigins: env.array('TRUSTED_ORIGINS', []),
      rateLimit: { enabled: env.bool('SHIM_RATE_LIMIT', true) },
      apple: {
        teamId: env('APPLE_TEAM_ID'),
        keyId: env('APPLE_KEY_ID'),
        privateKey: env('APPLE_PRIVATE_KEY'),
      },
    },
  },
});
