import {
  ChangePasswordInputSchema,
  DisableTwoFactorInputSchema,
  ForgotPasswordInputSchema,
  LogoutInputSchema,
  ResetPasswordInputSchema,
  EnableTwoFactorInputSchema,
  LoginInputSchema,
  RefreshInputSchema,
  VerifyTotpInputSchema,
} from '@secure360/shared';

// Request schemas of each route, from packages/shared (AGENTS.md rule 4). The same objects type validatedOf().
export const loginSchemas = { body: LoginInputSchema };
export const verifyTwoFactorSchemas = { body: VerifyTotpInputSchema };
export const refreshSchemas = { body: RefreshInputSchema };

// 2FA enrolment (task 15). setup takes no body at all.
export const twoFactorSetupSchemas = {};
export const enableTwoFactorSchemas = { body: EnableTwoFactorInputSchema };
export const disableTwoFactorSchemas = { body: DisableTwoFactorInputSchema };

// Logout, password reset and change (task 14).
export const logoutSchemas = { body: LogoutInputSchema };
export const forgotPasswordSchemas = { body: ForgotPasswordInputSchema };
export const resetPasswordSchemas = { body: ResetPasswordInputSchema };
export const changePasswordSchemas = { body: ChangePasswordInputSchema };
