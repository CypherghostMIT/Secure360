import { generateSecret, generateSync } from 'otplib';
import { TOTP_PERIOD_SECONDS, verifyTotpCode } from '../../src/platform/auth';

const secret = generateSecret();
const NOW_MS = Date.UTC(2026, 11, 4, 12, 0, 10);
const stepAt = (ms: number) => Math.floor(ms / 1000 / TOTP_PERIOD_SECONDS);
const codeAt = (ms: number) => generateSync({ secret, epoch: Math.floor(ms / 1000) });

describe('verifyTotpCode', () => {
  it('returns the RFC 6238 time step of a current code', () => {
    expect(verifyTotpCode(secret, codeAt(NOW_MS), { nowMs: NOW_MS })).toBe(stepAt(NOW_MS));
  });

  it('tolerates one step of clock drift either way (L2 §8.2)', () => {
    const previous = NOW_MS - TOTP_PERIOD_SECONDS * 1000;
    const next = NOW_MS + TOTP_PERIOD_SECONDS * 1000;

    expect(verifyTotpCode(secret, codeAt(previous), { nowMs: NOW_MS })).toBe(stepAt(previous));
    expect(verifyTotpCode(secret, codeAt(next), { nowMs: NOW_MS })).toBe(stepAt(next));
  });

  it('refuses a code two steps away', () => {
    const old = NOW_MS - 2 * TOTP_PERIOD_SECONDS * 1000;

    expect(verifyTotpCode(secret, codeAt(old), { nowMs: NOW_MS })).toBeUndefined();
  });

  it('refuses a step that is not after the last accepted one (replay)', () => {
    const code = codeAt(NOW_MS);

    expect(
      verifyTotpCode(secret, code, { nowMs: NOW_MS, afterStep: stepAt(NOW_MS) }),
    ).toBeUndefined();
    expect(verifyTotpCode(secret, code, { nowMs: NOW_MS, afterStep: stepAt(NOW_MS) - 1 })).toBe(
      stepAt(NOW_MS),
    );
  });

  it.each(['', '12345', '1234567', 'abcdef', '12 456'])('refuses the malformed code %j', (code) => {
    expect(verifyTotpCode(secret, code, { nowMs: NOW_MS })).toBeUndefined();
  });

  it('refuses a code made with another secret', () => {
    const other = generateSync({ secret: generateSecret(), epoch: Math.floor(NOW_MS / 1000) });
    // 1 in a million chance of a collision: the two secrets would have to agree on this step.
    if (other !== codeAt(NOW_MS))
      expect(verifyTotpCode(secret, other, { nowMs: NOW_MS })).toBeUndefined();
  });
});
