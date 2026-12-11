/** One `Set-Cookie` header: its name, its value, and whether it deletes the cookie. */
export const parseSetCookie = (cookie: string) => {
  const [pair = '', ...attributes] = cookie.split(';');
  const index = pair.indexOf('=');
  const name = pair.slice(0, index).trim();
  const value = pair.slice(index + 1).trim();
  const expired = attributes.some((attribute) =>
    /expires=thu, 01 jan 1970/i.test(attribute.trim())
  );
  return { name, value, deleted: expired || value === '' };
};
