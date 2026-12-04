import { assert } from '@silverhand/essentials';

import type {
  GetAuthorizationUri,
  GetUserInfo,
  GetConnectorConfig,
  CreateConnector,
  SocialConnector,
} from '@logto/connector-kit';
import {
  ConnectorError,
  ConnectorErrorCodes,
  validateConfig,
  ConnectorType,
  jsonGuard,
} from '@logto/connector-kit';
import { generateStandardId } from '@logto/shared/universal';
import { createRemoteJWKSet, jwtVerify } from 'jose';

import { defaultMetadata, jwksUri, issuer, authorizationEndpoint } from './constant.js';
import { appleConfigGuard, dataGuard, type AppleConfig } from './types.js';

const generateNonce = () => generateStandardId();
const appleKeys = createRemoteJWKSet(new URL(jwksUri));

// Apple sends `email_verified` as either a boolean or a string.
// See https://developer.apple.com/documentation/signinwithapplejs/authorizationi/id_token
const isEmailVerified = (value: unknown) => value === true || value === 'true';

const getAuthorizationUri =
  (getConfig: GetConnectorConfig): GetAuthorizationUri =>
  async ({ state, redirectUri, scope }, setSession) => {
    const config = await getConfig(defaultMetadata.id);

    validateConfig(config, appleConfigGuard);

    const nonce = generateNonce();

    const queryParameters = new URLSearchParams({
      client_id: config.clientId,
      redirect_uri: redirectUri,
      scope: scope ?? config.scope ?? '',
      state,
      nonce,
      // https://developer.apple.com/documentation/sign_in_with_apple/sign_in_with_apple_js/incorporating_sign_in_with_apple_into_other_platforms#3332113
      response_type: 'code id_token',
      response_mode: 'form_post',
    });

    assert(
      setSession,
      new ConnectorError(ConnectorErrorCodes.NotImplemented, {
        message: "'setSession' is not implemented.",
      })
    );
    await setSession({ nonce });

    return `${authorizationEndpoint}?${queryParameters.toString()}`;
  };

const verifyNonce = async (
  nonce: unknown,
  required: boolean,
  getSession: Parameters<GetUserInfo>[1]
) => {
  if (!required && !nonce) {
    return;
  }

  assert(
    getSession,
    new ConnectorError(ConnectorErrorCodes.NotImplemented, {
      message: "'getSession' is not implemented.",
    })
  );
  const { nonce: validationNonce } = await getSession();

  assert(
    validationNonce && typeof nonce === 'string' && validationNonce === nonce,
    new ConnectorError(ConnectorErrorCodes.SocialIdTokenInvalid)
  );
};

const tokenValidationOptions = ({ clientId, nativeBundleIds }: AppleConfig, native: boolean) => {
  if (!native) {
    return { issuer, audience: clientId };
  }
  if (!nativeBundleIds?.length) {
    throw new ConnectorError(ConnectorErrorCodes.SocialIdTokenInvalid);
  }
  return { issuer, audience: nativeBundleIds, requiredClaims: ['exp', 'iat', 'sub', 'nonce'] };
};

const getUserInfo =
  (getConfig: GetConnectorConfig): GetUserInfo =>
  async (data, getSession) => {
    const credentials = await authorizationCallbackHandler(data);
    const { user } = credentials;
    const native = 'native_id_token' in credentials;
    const idToken = native ? credentials.native_id_token : credentials.id_token;

    if (!idToken) {
      throw new ConnectorError(ConnectorErrorCodes.SocialIdTokenInvalid);
    }

    const config = await getConfig(defaultMetadata.id);
    validateConfig(config, appleConfigGuard);

    try {
      const { payload } = await jwtVerify(
        idToken,
        appleKeys,
        tokenValidationOptions(config, native)
      );

      await verifyNonce(payload.nonce, native, getSession);

      if (!payload.sub) {
        throw new ConnectorError(ConnectorErrorCodes.SocialIdTokenInvalid);
      }

      return {
        id: payload.sub,
        // Take the email only from the signed ID token, which Apple includes on every
        // authorization. The `user` field is posted outside the token and only on the first
        // authorization, so it supplies just the name, which the ID token never carries.
        // See https://developer.apple.com/documentation/signinwithapple/authenticating-users-with-sign-in-with-apple
        email:
          payload.email && isEmailVerified(payload.email_verified)
            ? String(payload.email)
            : undefined,
        name: [user?.name?.firstName, user?.name?.lastName].filter(Boolean).join(' ') || undefined,
        rawData: native ? jsonGuard.parse(payload) : jsonGuard.parse(data),
      };
    } catch {
      throw new ConnectorError(ConnectorErrorCodes.SocialIdTokenInvalid);
    }
  };

const authorizationCallbackHandler = async (parameterObject: unknown) => {
  const result = dataGuard.safeParse(parameterObject);

  if (!result.success) {
    throw new ConnectorError(ConnectorErrorCodes.General, 'Invalid Apple authorization response.');
  }

  return result.data;
};

const createAppleConnector: CreateConnector<SocialConnector> = async ({ getConfig }) => {
  return {
    metadata: defaultMetadata,
    type: ConnectorType.Social,
    configGuard: appleConfigGuard,
    getAuthorizationUri: getAuthorizationUri(getConfig),
    getUserInfo: getUserInfo(getConfig),
  };
};

export default createAppleConnector;
