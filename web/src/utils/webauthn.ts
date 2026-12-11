import { api } from '../api/client';
import type { Passkey, User } from '../types';

export function base64UrlToUint8Array(base64url: string): Uint8Array<ArrayBuffer> {
  const padLen = (4 - (base64url.length % 4)) % 4;
  const base64 = (base64url + '='.repeat(padLen)).replace(/-/g, '+').replace(/_/g, '/');
  const raw = window.atob(base64);
  const buf = new ArrayBuffer(raw.length);
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < raw.length; i++) {
    bytes[i] = raw.charCodeAt(i);
  }
  return bytes;
}

export function arrayBufferToBase64Url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    buf instanceof ArrayBuffer
      ? new Uint8Array(buf)
      : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function isRawIPAddress(hostname: string): boolean {
  const h = hostname.trim().replace(/^\[|\]$/g, '');
  if (!h) return true;
  // IPv4
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
  // IPv6
  if (h.includes(':')) return true;
  return false;
}

export interface PasskeyEnvCheck {
  supported: boolean;
  reason?: 'no_webauthn' | 'insecure_context' | 'raw_ip';
  hostname: string;
}

export function checkPasskeyEnvironment(): PasskeyEnvCheck {
  const hostname = typeof window !== 'undefined' ? window.location.hostname : '';
  if (typeof window === 'undefined' || typeof window.PublicKeyCredential === 'undefined' || !navigator.credentials) {
    return { supported: false, reason: 'no_webauthn', hostname };
  }
  if (!window.isSecureContext) {
    return { supported: false, reason: 'insecure_context', hostname };
  }
  if (isRawIPAddress(hostname)) {
    return { supported: false, reason: 'raw_ip', hostname };
  }
  return { supported: true, hostname };
}

export function suggestPasskeyName(): string {
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : '';
  let os = 'Device';
  if (/Mac OS X|Macintosh/i.test(ua)) os = 'Mac';
  else if (/iPhone/i.test(ua)) os = 'iPhone';
  else if (/iPad/i.test(ua)) os = 'iPad';
  else if (/Windows/i.test(ua)) os = 'Windows';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/Linux/i.test(ua)) os = 'Linux';

  let browser = '';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/Chrome\//i.test(ua)) browser = 'Chrome';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';
  else if (/Safari\//i.test(ua)) browser = 'Safari';

  return browser ? `${os} (${browser})` : `${os} Passkey`;
}

export function algLabel(alg: number): string {
  switch (alg) {
    case -7:
      return 'ES256';
    case -257:
      return 'RS256';
    case -8:
      return 'EdDSA';
    default:
      return `ALG ${alg}`;
  }
}

export function formatPasskeyError(err: any, L: (zh: string, en: string) => string): string {
  const name = err?.name || '';
  if (name === 'NotAllowedError') {
    return L(
      '已取消 Passkey 验证或操作超时（如使用自签证书，请确保通过 localhost 或受信任证书域名访问）',
      'Passkey prompt was cancelled or timed out (ensure you access via localhost or a trusted HTTPS domain)'
    );
  }
  if (name === 'InvalidStateError') {
    return L('此设备上的 Passkey 已经注册过', 'A Passkey from this authenticator is already registered');
  }
  if (name === 'SecurityError') {
    return L(
      '浏览器安全策略拒绝了 Passkey（需使用 localhost 或有效 HTTPS 域名，不能使用纯 IP）',
      'Browser security policy blocked Passkey (requires localhost or a valid HTTPS domain, not a raw IP)'
    );
  }
  return err?.message || L('Passkey 操作失败', 'Passkey operation failed');
}

export async function registerPasskey(name: string): Promise<Passkey> {
  const begin = await api.post<{
    challengeId: string;
    publicKey: {
      challenge: string;
      rp: PublicKeyCredentialRpEntity;
      user: { id: string; name: string; displayName: string };
      pubKeyCredParams: PublicKeyCredentialParameters[];
      timeout?: number;
      attestation?: AttestationConveyancePreference;
      authenticatorSelection?: AuthenticatorSelectionCriteria;
      excludeCredentials?: { type: PublicKeyCredentialType; id: string; transports?: AuthenticatorTransport[] }[];
    };
  }>('/api/auth/passkeys/register/begin');

  const pk = begin.publicKey;
  const creationOptions: PublicKeyCredentialCreationOptions = {
    challenge: base64UrlToUint8Array(pk.challenge),
    rp: pk.rp,
    user: {
      id: base64UrlToUint8Array(pk.user.id),
      name: pk.user.name,
      displayName: pk.user.displayName,
    },
    pubKeyCredParams: pk.pubKeyCredParams,
    timeout: pk.timeout || 60000,
    attestation: pk.attestation || 'none',
    authenticatorSelection: pk.authenticatorSelection,
    excludeCredentials: (pk.excludeCredentials || []).map((c) => ({
      type: c.type,
      id: base64UrlToUint8Array(c.id),
      transports: c.transports,
    })),
  };

  const cred = (await navigator.credentials.create({
    publicKey: creationOptions,
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error('No credential returned');
  }

  const resp = cred.response as AuthenticatorAttestationResponse;
  const transports = typeof resp.getTransports === 'function' ? resp.getTransports() : [];

  return api.post<Passkey>('/api/auth/passkeys/register/finish', {
    challengeId: begin.challengeId,
    name: name.trim() || suggestPasskeyName(),
    id: cred.id,
    rawId: arrayBufferToBase64Url(cred.rawId),
    response: {
      clientDataJSON: arrayBufferToBase64Url(resp.clientDataJSON),
      attestationObject: arrayBufferToBase64Url(resp.attestationObject),
      transports,
    },
  });
}

export async function authenticateWithPasskey(username?: string): Promise<{ token: string; user: User }> {
  const begin = await api.post<{
    challengeId: string;
    publicKey: {
      challenge: string;
      rpId?: string;
      timeout?: number;
      userVerification?: UserVerificationRequirement;
      allowCredentials?: { type: PublicKeyCredentialType; id: string; transports?: AuthenticatorTransport[] }[];
    };
  }>('/api/auth/passkey/login/begin', username?.trim() ? { username: username.trim() } : {});

  const pk = begin.publicKey;
  const requestOptions: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToUint8Array(pk.challenge),
    rpId: pk.rpId,
    timeout: pk.timeout || 60000,
    userVerification: pk.userVerification || 'preferred',
    allowCredentials: pk.allowCredentials?.map((c) => ({
      type: c.type,
      id: base64UrlToUint8Array(c.id),
      transports: c.transports,
    })),
  };

  const assertion = (await navigator.credentials.get({
    publicKey: requestOptions,
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error('No assertion returned');
  }

  const resp = assertion.response as AuthenticatorAssertionResponse;
  return api.post<{ token: string; user: User }>('/api/auth/passkey/login/finish', {
    challengeId: begin.challengeId,
    id: assertion.id,
    rawId: arrayBufferToBase64Url(assertion.rawId),
    response: {
      clientDataJSON: arrayBufferToBase64Url(resp.clientDataJSON),
      authenticatorData: arrayBufferToBase64Url(resp.authenticatorData),
      signature: arrayBufferToBase64Url(resp.signature),
      userHandle: resp.userHandle ? arrayBufferToBase64Url(resp.userHandle) : '',
    },
  });
}
