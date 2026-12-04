import type {
  TwoFactorSetupResponseSchema,
  TwoFactorStatusResponseSchema,
} from '@secure360/shared';
import type { RequestHandler } from 'express';
import { toSuccessEnvelope } from '../../http/respond';
import { tenantOf } from '../../http/tenant-context';
import { validatedOf } from '../../http/validate';
import { metaOf, noStore } from './auth.http';
import { disableTwoFactorSchemas, enableTwoFactorSchemas } from './auth.schema';
import type { TwoFactorService } from './two-factor.service';

const statusEnvelope = (is2faEnabled: boolean) =>
  toSuccessEnvelope<typeof TwoFactorStatusResponseSchema>({ is2faEnabled });

export function createTwoFactorController(service: TwoFactorService) {
  // The secret is in the body: same no-store rule as tokens.
  const setup: RequestHandler = async (req, res) => {
    const { secret, otpauthUri } = await service.setup(tenantOf(req), metaOf(req));
    noStore(res).json(
      toSuccessEnvelope<typeof TwoFactorSetupResponseSchema>({ secret, otpauthUri }),
    );
  };

  const enable: RequestHandler = async (req, res) => {
    const { body } = validatedOf(req, enableTwoFactorSchemas);
    await service.enable(tenantOf(req), body.code, metaOf(req));
    res.json(statusEnvelope(true));
  };

  const disable: RequestHandler = async (req, res) => {
    const { body } = validatedOf(req, disableTwoFactorSchemas);
    await service.disable(tenantOf(req), body.password, metaOf(req));
    res.json(statusEnvelope(false));
  };

  return { setup, enable, disable };
}
