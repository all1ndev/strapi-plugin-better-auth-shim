'use strict';

const path = require('path');

/** SQLite by default; `DATABASE_CLIENT=postgres|mysql` with the `DATABASE_*` connection. */
module.exports = ({ env }) => {
  const client = env('DATABASE_CLIENT', 'sqlite');

  if (client === 'sqlite') {
    return {
      connection: {
        client: 'sqlite',
        connection: {
          filename: path.join(__dirname, '..', env('DATABASE_FILENAME', '.tmp/data.db')),
        },
        useNullAsDefault: true,
      },
    };
  }

  return {
    connection: {
      client,
      connection: {
        host: env('DATABASE_HOST', '127.0.0.1'),
        port: env.int('DATABASE_PORT', client === 'postgres' ? 5432 : 3306),
        database: env('DATABASE_NAME', 'strapi'),
        user: env('DATABASE_USERNAME', 'strapi'),
        password: env('DATABASE_PASSWORD', 'strapi'),
        // MySQL 8.4 authenticates with caching_sha2_password. Test databases are on localhost
        // without TLS, so let the driver fetch the server's key.
        ...(client === 'mysql' ? { allowPublicKeyRetrieval: true } : {}),
      },
    },
  };
};
