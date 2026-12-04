import { loadCommonPasswords } from '../../src/platform/auth/common-passwords';

const list = loadCommonPasswords();

describe('common password list (task 14)', () => {
  it.each([
    '123456',
    'password',
    'qwerty',
    'azerty',
    'AZERTY',
    'Password2024',
    '2024Azerty!',
    'Qwerty123456',
  ])('refuses %s', (password) => {
    expect(list.isCommon(password)).toBe(true);
  });

  it.each(['Correct-Horse-9', 'Mboa-Ndole-2026', 'Tr4vail-Douala'])('accepts %s', (password) => {
    expect(list.isCommon(password)).toBe(false);
  });

  it('ignores a core too short to mean anything', () => {
    expect(list.isCommon('Ab1234567890')).toBe(false);
  });
});
