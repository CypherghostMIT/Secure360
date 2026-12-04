import {
  DisableTwoFactorInputSchema,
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
