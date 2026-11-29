import { ZxcvbnFactory } from '@zxcvbn-ts/core';
import * as zxcvbnCommonPackage from '@zxcvbn-ts/language-common';
import * as zxcvbnEnPackage from '@zxcvbn-ts/language-en';

import { SECURITY_HEALTH_MIN_PASSWORD_LENGTH, SECURITY_HEALTH_MIN_ZXCVBN_SCORE } from './config.ts';
import type {
  CredentialHealthStatus,
  HealthEvaluationCredential,
  PasswordStrengthResult,
  VaultSecurityHealthReport,
} from './types.ts';

let cachedAnalyzer: ZxcvbnFactory | null = null;

function getZxcvbnAnalyzer(): ZxcvbnFactory {
  if (cachedAnalyzer === null) {
    cachedAnalyzer = new ZxcvbnFactory({
      translations: zxcvbnEnPackage.translations,
      graphs: zxcvbnCommonPackage.adjacencyGraphs,
      dictionary: {
        ...zxcvbnCommonPackage.dictionary,
        ...zxcvbnEnPackage.dictionary,
      },
    });
  }
  return cachedAnalyzer;
}

/**
 * Evaluate password strength completely offline using `@zxcvbn-ts` dictionaries.
 * Never transmits passwords over the network.
 */
export function evaluatePasswordStrength(
  password: string,
  userInputs: readonly string[] = [],
): PasswordStrengthResult {
  const analyzer = getZxcvbnAnalyzer();
  const result = analyzer.check(password, [...userInputs]);
  const crackTimeDisplay = result.crackTimes.offlineSlowHashingXPerSecond.display;

  return {
    score: result.score,
    crackTimeDisplay,
    warning: result.feedback.warning ?? '',
    suggestions: [...result.feedback.suggestions],
    isWeak: result.score < SECURITY_HEALTH_MIN_ZXCVBN_SCORE,
  };
}

/**
 * Compute in-memory Security Health findings across decrypted Credentials
 * (`SECURITY_ARCHITECTURE.md` §3: Weak `score < 3`, Short `length < 12`, Reused `2+`).
 * Uses a transient `Map` that is discarded immediately after reporting.
 */
export function analyzeVaultSecurityHealth(
  credentials: readonly HealthEvaluationCredential[],
): VaultSecurityHealthReport {
  const reuseTracker = new Map<string, string[]>();

  for (const item of credentials) {
    if (item.password.length === 0) {
      continue;
    }
    const existing = reuseTracker.get(item.password);
    if (existing !== undefined) {
      existing.push(item.id);
    } else {
      reuseTracker.set(item.password, [item.id]);
    }
  }

  const reusedIds = new Set<string>();
  const reusedGroups: { readonly count: number; readonly itemIds: readonly string[] }[] = [];

  for (const ids of reuseTracker.values()) {
    if (ids.length >= 2) {
      reusedGroups.push({ count: ids.length, itemIds: [...ids] });
      for (const id of ids) {
        reusedIds.add(id);
      }
    }
  }
  reuseTracker.clear();

  let weakCount = 0;
  let shortCount = 0;
  let reusedCount = 0;
  let needsReviewCount = 0;

  const items: CredentialHealthStatus[] = credentials.map((cred) => {
    const strength = evaluatePasswordStrength(cred.password, [cred.serviceName, cred.username]);
    const isWeak = strength.isWeak;
    const isShort = cred.password.length < SECURITY_HEALTH_MIN_PASSWORD_LENGTH;
    const isReused = reusedIds.has(cred.id);
    const needsReview = isWeak || isShort || isReused;

    if (isWeak) weakCount += 1;
    if (isShort) shortCount += 1;
    if (isReused) reusedCount += 1;
    if (needsReview) needsReviewCount += 1;

    return {
      id: cred.id,
      serviceName: cred.serviceName,
      username: cred.username,
      score: strength.score,
      isWeak,
      isShort,
      isReused,
      needsReview,
    };
  });

  return {
    totalCount: credentials.length,
    weakCount,
    shortCount,
    reusedCount,
    needsReviewCount,
    items,
    reusedGroups,
  };
}
