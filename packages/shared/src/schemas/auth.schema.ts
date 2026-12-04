import { z } from 'zod';
import {
  EmailSchema,
  ExistingPasswordSchema,
  OpaqueTokenSchema,
  PasswordSchema,
} from './primitives.schema.js';

// Login does not apply the password policy: a wrong password must get UNAUTHENTICATED, not a policy hint.
// It still applies the shared password transformation (NFC, no control characters, 72 bytes), never trimming.
export const LoginInputSchema = z
  .object({
    email: EmailSchema,
    password: ExistingPasswordSchema,
  })
  .strict();

// The 5-minute MFA token travels in the Authorization header (L2 §8.2), so the body holds only the code.
export const VerifyTotpInputSchema = z
  .object({
    code: z
      .string()
      .trim()
      .regex(/^\d{6}$/),
  })
  .strict();

// Mobile sends the refresh token in the body; the web sends it as an HttpOnly cookie with an empty body (L2 §8.2).
export const RefreshInputSchema = z
  .object({
    refreshToken: OpaqueTokenSchema.optional(),
  })
  .strict();

export const ForgotPasswordInputSchema = z.object({ email: EmailSchema }).strict();

// Also used by the single-use set-password link sent to new users (same token mechanism as reset).
export const ResetPasswordInputSchema = z
  .object({
    token: OpaqueTokenSchema,
    newPassword: PasswordSchema,
  })
  .strict();

export const ChangePasswordInputSchema = z
  .object({
    currentPassword: ExistingPasswordSchema,
    newPassword: PasswordSchema,
  })
  .strict();

// Responses (L2 §8.2, Figure F13). Tokens are opaque to clients: they are stored, sent back, never decoded.

/** A complete session. The web dashboard receives refreshToken as an HttpOnly cookie instead (task 13). */
export const SessionResponseSchema = z
  .object({
    accessToken: z.string().min(1),
    refreshToken: OpaqueTokenSchema.optional(),
    // Seconds until the access token expires, so the client can refresh ahead of time.
    expiresIn: z.int().positive(),
    // First login with a password set by an ADMIN: the client must open the change-password screen.
    mustChangePassword: z.boolean(),
  })
  .strict();

/** Password accepted, 2FA enabled: the 5-minute MFA token goes in the Authorization header of verify-2fa. */
export const MfaChallengeResponseSchema = z
  .object({
    mfaRequired: z.literal(true),
    mfaToken: z.string().min(1),
  })
  .strict();

export const LoginResponseSchema = z.union([SessionResponseSchema, MfaChallengeResponseSchema]);
