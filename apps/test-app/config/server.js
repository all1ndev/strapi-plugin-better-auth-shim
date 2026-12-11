'use strict';

module.exports = ({ env }) => ({
  host: env('HOST', '127.0.0.1'),
  port: env.int('PORT', 1337),
  // The shim builds its social callback and link URLs from it
  url: env('PUBLIC_URL', `http://127.0.0.1:${env.int('PORT', 1337)}`),
  app: {
    keys: env.array('APP_KEYS', ['testKeyA', 'testKeyB']),
  },
});
