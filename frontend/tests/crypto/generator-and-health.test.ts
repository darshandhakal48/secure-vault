import { describe, expect, it, vi } from 'vitest';

import {
  analyzeVaultSecurityHealth,
  evaluatePasswordStrength,
  generatePassword,
  isCryptoError,
  randomUnbiasedInt,
} from '@/lib/crypto/index.ts';

describe('Zero-modulo-bias CSPRNG password generator and offline @zxcvbn-ts health analyzer', () => {
  it('uses CSPRNG rejection sampling without Math.random and avoids modulo bias', () => {
    const mathRandomSpy = vi.spyOn(Math, 'random');

    // Stub getRandomValues to yield an out-of-range biased value first (>= maxValid for upperBound=3),
    // where 2^32 = 1431655765 * 3 + 1 -> maxValid = 0xFFFF_FFFF; so 0xFFFF_FFFF must be rejected
    // and trigger a second draw returning unbiased 5.
    const originalGetRandomValues = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
    let drawCount = 0;
    const biasedHigh = 0xffff_ffff;
    const getRandomValuesSpy = vi
      .spyOn(globalThis.crypto, 'getRandomValues')
      .mockImplementation((array) => {
        if (array instanceof Uint32Array && array.length === 1) {
          drawCount += 1;
          array[0] = drawCount === 1 ? biasedHigh : 5;
          return array;
        }
        return originalGetRandomValues(array);
      });

    try {
      const value = randomUnbiasedInt(3);
      expect(drawCount).toBe(2);
      expect(value).toBe(5 % 3);
      expect(mathRandomSpy).not.toHaveBeenCalled();
    } finally {
      getRandomValuesSpy.mockRestore();
      mathRandomSpy.mockRestore();
    }
  });

  it('generates passwords meeting default and custom class rules and rejects invalid options', () => {
    const defaultPwd = generatePassword();
    expect(defaultPwd.length).toBe(16);
    expect(defaultPwd.password.length).toBe(16);
    expect(defaultPwd.password).toMatch(/[A-Z]/);
    expect(defaultPwd.password).toMatch(/[a-z]/);
    expect(defaultPwd.password).toMatch(/[0-9]/);
    expect(defaultPwd.password).toMatch(/[!@#$%^&*()\-_=+[\]{};:,.?/]/);

    const digitsOnly = generatePassword({
      length: 24,
      uppercase: false,
      lowercase: false,
      numbers: true,
      symbols: false,
    });
    expect(digitsOnly.password).toMatch(/^[0-9]{24}$/);
    expect(digitsOnly.charsetSize).toBe(10);

    for (const invalid of [
      { length: 7 },
      { length: 129 },
      { uppercase: false, lowercase: false, numbers: false, symbols: false },
    ]) {
      let caught: unknown;
      try {
        generatePassword(invalid);
      } catch (err) {
        caught = err;
      }
      expect(isCryptoError(caught)).toBe(true);
      if (isCryptoError(caught)) {
        expect(caught.code).toBe('INVALID_INPUT');
      }
    }
  });

  it('evaluates password strength offline and classifies Weak, Short, Reused, and Needs Review accurately', () => {
    const weakStrength = evaluatePasswordStrength('password123', ['GitHub']);
    expect(weakStrength.score).toBeLessThan(3);
    expect(weakStrength.isWeak).toBe(true);

    const strongStrength = evaluatePasswordStrength('K9!mPx#7vQz2@LkR5$Tn8');
    expect(strongStrength.score).toBeGreaterThanOrEqual(3);
    expect(strongStrength.isWeak).toBe(false);

    const report = analyzeVaultSecurityHealth([
      {
        id: 'item-1',
        serviceName: 'Weak Short Reused',
        username: 'alice',
        password: 'password',
      },
      {
        id: 'item-2',
        serviceName: 'Duplicate Pass One',
        username: 'alice',
        password: 'SameStrongEnoughPass!99#',
      },
      {
        id: 'item-3',
        serviceName: 'Duplicate Pass Two',
        username: 'bob',
        password: 'SameStrongEnoughPass!99#',
      },
      {
        id: 'item-4',
        serviceName: 'Short Unique Strongish',
        username: 'carol',
        password: 'X9!kLm#2pQ', // 10 chars < 12
      },
      {
        id: 'item-5',
        serviceName: 'Healthy Entry',
        username: 'dave',
        password: 'U7!xKq#9mZp2@BvW4$Ld8',
      },
    ]);

    expect(report.totalCount).toBe(5);
    expect(report.reusedCount).toBe(2);
    expect(report.reusedGroups).toEqual([{ count: 2, itemIds: ['item-2', 'item-3'] }]);
    expect(JSON.stringify(report)).not.toContain('SameStrongEnoughPass!99#');

    const byId = new Map(report.items.map((item) => [item.id, item]));
    expect(byId.get('item-1')).toMatchObject({
      isWeak: true,
      isShort: true,
      isReused: false,
      needsReview: true,
    });
    expect(byId.get('item-2')).toMatchObject({
      isReused: true,
      isShort: false,
      needsReview: true,
    });
    expect(byId.get('item-4')).toMatchObject({
      isShort: true,
      isReused: false,
      needsReview: true,
    });
    expect(byId.get('item-5')).toMatchObject({
      isWeak: false,
      isShort: false,
      isReused: false,
      needsReview: false,
    });
  });
});
