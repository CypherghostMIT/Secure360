import { readFileSync } from 'node:fs';
import { join } from 'node:path';

// src/platform/auth and dist/platform/auth are both three levels below apps/api, so one path serves tests and the
// built server. The file ships with the API (no network call: data stays in Cameroon, AGENTS.md).
const DEFAULT_LIST_PATH = join(__dirname, '..', '..', '..', 'data', 'common-passwords.txt');

// The policy (10+ characters, upper, lower, digit) already refuses almost every listed password as typed, so the
// check also looks at the letters a password is built around: "Password2024!" and "2024azerty" are the listed
// "password" and "azerty" with digits and symbols added, which is exactly how people satisfy such a policy.
const MIN_CORE_LENGTH = 4;
const EDGE_NOISE = /^[^\p{L}]+|[^\p{L}]+$/gu;

export interface CommonPasswordList {
  isCommon(password: string): boolean;
}

export function loadCommonPasswords(path: string = DEFAULT_LIST_PATH): CommonPasswordList {
  const words = new Set(
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- a constant path or a test fixture, never input
    readFileSync(path, 'utf8')
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '' && !line.startsWith('#')),
  );
  if (words.size === 0) throw new Error('common password list is empty');
  return {
    isCommon(password) {
      // Input is already NFC (PasswordSchema); lower-casing makes "AZERTY" and "azerty" the same word.
      const lowered = password.toLowerCase();
      const core = lowered.replace(EDGE_NOISE, '');
      return words.has(lowered) || (core.length >= MIN_CORE_LENGTH && words.has(core));
    },
  };
}
