/** A string with something in it: not `undefined`, `null` or `''`. */
export const isNonEmpty = (value: string | null | undefined): value is string =>
  value !== undefined && value !== null && value !== '';
