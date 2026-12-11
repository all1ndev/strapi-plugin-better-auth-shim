import { createRequire } from 'node:module';
import type * as StrapiUtils from '@strapi/utils';

/**
 * Every runtime value from `@strapi/*` comes through here, loaded with `require`. A static
 * `import` would resolve the `import` condition, which loads Strapi's ESM build: a second copy
 * next to the CommonJS one the app runs, so `instanceof` checks on its errors fail. Type-only
 * imports (`import type`) are fine anywhere.
 */
const require = createRequire(import.meta.url);

export const { errors, buildSessionMetadata } = require('@strapi/utils') as typeof StrapiUtils;

export { require };
