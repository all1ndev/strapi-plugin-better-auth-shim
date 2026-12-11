# strapi-plugin-better-auth-shim

A Strapi 5 plugin that serves the [Better Auth](https://better-auth.com) HTTP contract on top of Users & Permissions, so a frontend can use `better-auth/client` today. It copies the contract of the end-users plugin ([strapi/strapi#28503](https://github.com/strapi/strapi/pull/28503)). When that plugin replaces Users & Permissions, remove the shim and the client's `basePath`.

- Plugin, setup and usage: [packages/strapi-plugin-better-auth-shim](packages/strapi-plugin-better-auth-shim/README.md)
- How it works: [docs/architecture.md](docs/architecture.md)

## Repository

| Path                                      | What                                                                                          |
| ----------------------------------------- | --------------------------------------------------------------------------------------------- |
| `packages/strapi-plugin-better-auth-shim` | The plugin, built with `@strapi/sdk-plugin`                                                   |
| `apps/test-app`                           | The Strapi app the tests run: Users & Permissions, the shim and an `article` type             |
| `tests/api`                               | API tests on the running app, and tests with the real `better-auth/client`                    |
| `scripts/start-app.cjs`                   | Boots the test app on a fresh database, fakes GitHub and Apple, answers test actions over IPC |

## Development

Node 22 and pnpm 12 (`mise install`).

```bash
pnpm install
pnpm build        # the plugin
pnpm typecheck
pnpm test         # builds the plugin, then runs the API tests
pnpm verify       # strapi-plugin verify
```
