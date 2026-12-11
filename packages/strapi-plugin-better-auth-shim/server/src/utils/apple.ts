import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

import { isNonEmpty } from './strings.ts';

/**
 * Sign in with Apple, which U&P has no provider for. Apple differs from the OAuth providers U&P's
 * flow handles: the client secret is a JWT signed with the app's private key, and asking for the
 * email makes Apple POST the callback (`response_mode=form_post`).
 */
export const APPLE_ISSUER = 'https://appleid.apple.com';
export const APPLE_AUTHORIZE_URL = 'https://appleid.apple.com/auth/authorize';
export const APPLE_TOKEN_URL = 'https://appleid.apple.com/auth/token';
export const APPLE_JWKS_URL = 'https://appleid.apple.com/auth/keys';

export interface AppleConfig {
  /** The Apple developer team id. */
  teamId?: string;
  /** The id of the Sign in with Apple private key. */
  keyId?: string;
  /** The private key (`.p8` content, PEM). */
  privateKey?: string;
}

export interface AppleIdentity {
  sub: string;
  email: string;
  nonce?: string | undefined;
}

type AppleJwk = crypto.JsonWebKey & { kid: string };

export const isAppleConfigured = (
  config: AppleConfig | undefined
): config is Required<AppleConfig> =>
  isNonEmpty(config?.teamId) && isNonEmpty(config.keyId) && isNonEmpty(config.privateKey);

export const buildAuthorizeUrl = ({
  clientId,
  redirectUri,
  state,
  nonce,
}: {
  clientId: string;
  redirectUri: string;
  state: string;
  nonce: string;
}) => {
  const url = new URL(APPLE_AUTHORIZE_URL);
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('response_mode', 'form_post');
  url.searchParams.set('scope', 'name email');
  url.searchParams.set('state', state);
  url.searchParams.set('nonce', nonce);
  return url.toString();
};

const clientSecret = (config: Required<AppleConfig>, clientId: string) =>
  jwt.sign({}, config.privateKey.replace(/\\n/g, '\n'), {
    algorithm: 'ES256',
    keyid: config.keyId,
    issuer: config.teamId,
    audience: APPLE_ISSUER,
    subject: clientId,
    expiresIn: '5m',
  });

export const exchangeCode = async ({
  config,
  clientId,
  code,
  redirectUri,
}: {
  config: Required<AppleConfig>;
  clientId: string;
  code: string;
  redirectUri: string;
}) => {
  const response = await fetch(APPLE_TOKEN_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
    body: new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret(config, clientId),
      code,
      grant_type: 'authorization_code',
      redirect_uri: redirectUri,
    }).toString(),
  });

  const body = (await response.json().catch(() => ({}))) as {
    access_token?: string;
    id_token?: string;
    error?: string;
  };

  if (!response.ok || !isNonEmpty(body.id_token)) {
    throw new Error(
      isNonEmpty(body.error)
        ? `Apple token exchange failed: ${body.error}`
        : 'Apple token exchange failed'
    );
  }

  return { access_token: body.access_token, id_token: body.id_token };
};

let jwksCache: { keys: AppleJwk[]; fetchedAt: number } | null = null;

const appleKey = async (kid: string) => {
  const fresh = jwksCache !== null && Date.now() - jwksCache.fetchedAt < 10 * 60 * 1000;
  if (!fresh || jwksCache?.keys.some((key) => key.kid === kid) !== true) {
    const response = await fetch(APPLE_JWKS_URL);
    if (!response.ok) {
      throw new Error('Could not fetch the Apple signing keys');
    }
    jwksCache = {
      keys: ((await response.json()) as { keys: AppleJwk[] }).keys,
      fetchedAt: Date.now(),
    };
  }

  const jwk = jwksCache.keys.find((key) => key.kid === kid);
  if (!jwk) {
    throw new Error('Unknown Apple signing key');
  }

  return crypto.createPublicKey({ key: jwk, format: 'jwk' });
};

/** Checks an Apple id token: signature, issuer, audience, expiry, nonce and a verified email. */
export const verifyIdToken = async (
  idToken: string,
  { clientId, nonce }: { clientId: string; nonce?: string | undefined }
): Promise<AppleIdentity> => {
  const decoded = jwt.decode(idToken, { complete: true });
  if (!decoded || typeof decoded.payload === 'string' || !isNonEmpty(decoded.header.kid)) {
    throw new Error('Invalid Apple id token');
  }

  const payload = jwt.verify(idToken, await appleKey(decoded.header.kid), {
    algorithms: ['RS256'],
    issuer: APPLE_ISSUER,
    audience: clientId,
  }) as jwt.JwtPayload & { email?: string; email_verified?: boolean | string; nonce?: string };

  if (nonce !== undefined && payload.nonce !== nonce) {
    throw new Error('Apple id token nonce mismatch');
  }

  // Apple sends booleans as strings in some tokens.
  if (!isNonEmpty(payload.email) || String(payload.email_verified) !== 'true') {
    throw new Error('Email not verified by Apple');
  }

  return { sub: String(payload.sub), email: payload.email, nonce: payload.nonce };
};
