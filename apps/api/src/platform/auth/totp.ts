import { generateSecret, generateURI, verifySync } from 'otplib';

// RFC 6238 defaults that every authenticator app uses: SHA-1, 6 digits, 30-second steps.
export const TOTP_PERIOD_SECONDS = 30;
// ±1 step (L2 §8.2): tolerates a phone clock up to 30 s off without widening the replay window further.
const TOLERANCE_SECONDS = TOTP_PERIOD_SECONDS;
const CODE = /^\d{6}$/;

/**
 * Checks a 6-digit code against a Base32 secret and returns the RFC 6238 time step it matched, or undefined.
 * The step is what makes replay protection possible: the caller accepts it only if it is greater than the last
 * accepted one (auth_accept_totp_step), atomically in the database. `afterStep` lets otplib skip steps already used.
 */
export function verifyTotpCode(
  secret: string,
  code: string,
  options: { readonly nowMs?: number; readonly afterStep?: number } = {},
): number | undefined {
  if (!CODE.test(code)) return undefined;
  const result = verifySync({
    secret,
    token: code,
    period: TOTP_PERIOD_SECONDS,
    epochTolerance: TOLERANCE_SECONDS,
    epoch: Math.floor((options.nowMs ?? Date.now()) / 1000),
    ...(options.afterStep !== undefined && { afterTimeStep: options.afterStep }),
  });
  // verifySync is typed for HOTP and TOTP; only a TOTP result carries the time step.
  return result.valid && 'timeStep' in result ? result.timeStep : undefined;
}

const ISSUER = 'Secure360';

/**
 * A new TOTP secret and its otpauth:// URI for the authenticator app (RFC 6238 defaults). otplib draws the secret
 * from the platform CSPRNG. The label is what the app shows next to the codes.
 */
export function createTotpEnrolment(label: string): { secret: string; otpauthUri: string } {
  const secret = generateSecret();
  return {
    secret,
    otpauthUri: generateURI({ issuer: ISSUER, label, secret, period: TOTP_PERIOD_SECONDS }),
  };
}
