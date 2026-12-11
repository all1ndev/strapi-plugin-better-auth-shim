import { expect } from 'vitest';

/** The value, or a failed test when it is `null` or `undefined`. */
export const must = <T>(value: T | null | undefined, what = 'value'): T => {
  if (value === null || value === undefined) {
    throw new Error(`Expected a ${what}, got ${String(value)}`);
  }
  return value;
};

/*
 * Vitest types its asymmetric matchers as `any`: typed `unknown` here, for use inside the
 * objects given to `toEqual` and `toMatchObject`.
 */
export const anyString: unknown = expect.any(String);
export const stringMatching = (pattern: RegExp): unknown => expect.stringMatching(pattern);
