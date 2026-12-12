# strapi-plugin-better-auth-shim

A Strapi 5 plugin that serves the [Better Auth](https://better-auth.com) HTTP contract on top of Users & Permissions, so a frontend can use `better-auth/client` today. It copies the contract of the end-users plugin ([strapi/strapi#28503](https://github.com/strapi/strapi/pull/28503)). When that plugin replaces Users & Permissions, remove the shim and the client's `basePath`.

- Plugin, setup and usage: [packages/strapi-plugin-better-auth-shim](packages/strapi-plugin-better-auth-shim/README.md)
- How it works: [docs/architecture.md](docs/architecture.md)
- Client examples: [docs/examples.md](docs/examples.md)
- Example app, Next.js with Strapi: [all1ndev/strapi-better-auth-demo](https://github.com/all1ndev/strapi-better-auth-demo)

## Repository

| Path                                      | What                                                                                          |
| ----------------------------------------- | --------------------------------------------------------------------------------------------- |
| `packages/strapi-plugin-better-auth-shim` | The plugin, ESM only, built with `tsc`                                                        |
| `apps/test-app`                           | The Strapi app the tests run: Users & Permissions, the shim and an `article` type             |
| `tests/api`                               | API tests on the running app, and tests with the real `better-auth/client`                    |
| `scripts/start-app.cjs`                   | Boots the test app on a fresh database, fakes GitHub and Apple, answers test actions over IPC |

## Development

Node 24 and pnpm 12 (`mise install`).

```bash
pnpm install
pnpm build        # the plugin
pnpm typecheck
pnpm lint         # ESLint, typescript-eslint strict type-checked
pnpm test         # builds the plugin, then runs the API tests (SQLite)
pnpm verify       # loads the built plugin from CommonJS, as Strapi does
```

The API tests also run on Postgres and MySQL. Each test file gets its own database, created and dropped by `scripts/start-app.cjs`:

```bash
docker run -d --rm --name shim-pg -e POSTGRES_USER=strapi -e POSTGRES_PASSWORD=strapi -p 5432:5432 postgres:16
DATABASE_CLIENT=postgres pnpm test

docker run -d --rm --name shim-mysql -e MYSQL_ROOT_PASSWORD=strapi -p 3306:3306 mysql:8.4
DATABASE_CLIENT=mysql DATABASE_USERNAME=root pnpm test
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the checks and the API tests on all three databases.
