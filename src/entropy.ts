/**
 * src/entropy.ts — Frontend Entropy Evaluation (Phase 2)
 *
 * Provides password entropy scoring using the zxcvbn library's
 * pattern-matching framework. Exports both the 0–4 score and
 * the raw guesses_log10 statistic for UI feedback.
 *
 * References:
 *   - PasswordCrackingWordlistQuality.pdf (PCWQ §2.3, §5.2)
 *   - zxcvbn: https://github.com/dropbox/zxcvbn
 *   - walkthrough.txt §2, Step 2.1
 */

// @ts-ignore — zxcvbn typings may not be available
import zxcvbn from "zxcvbn";

/**
 * Result of the entropy evaluation.
 */
export interface EntropyResult {
  /** zxcvbn score (0–4): 0 = trivial, 4 = very strong */
  score: number;

  /** Log10 of the number of guesses needed to crack this password */
  guesses_log10: number;

  /** Human-readable crack time estimate (offline, fast hashing) */
  crack_time_display: string;

  /** Raw number of guesses estimated by zxcvbn */
  guesses: number;

  /** Feedback suggestions for improving the password */
  feedback: {
    warning: string;
    suggestions: string[];
  };
}

/**
 * Evaluate the entropy of a password using zxcvbn's pattern-matching framework.
 *
 * The zxcvbn library detects common patterns (dictionary words, keyboard
 * sequences, dates, l33t substitutions, repeated characters) and estimates
 * the number of guesses an optimal attacker would need.
 *
 * From the PCWQ paper §5.2:
 *   "zxcvbn passwords are divided into 5 classes" (scores 0–4)
 *
 * @param password - The plaintext password to evaluate.
 * @returns EntropyResult with score, guesses_log10, and feedback.
 */
export function getEntropyScore(password: string): EntropyResult {
  if (!password || password.length === 0) {
    return {
      score: 0,
      guesses_log10: 0,
      crack_time_display: "instant",
      guesses: 0,
      feedback: {
        warning: "Password is empty.",
        suggestions: ["Enter a password to evaluate its strength."],
      },
    };
  }

  const result = zxcvbn(password);

  return {
    score: result.score,
    guesses_log10: result.guesses_log10,
    crack_time_display:
      result.crack_times_display?.offline_fast_hashing_1e10_per_second ??
      "unknown",
    guesses: result.guesses,
    feedback: {
      warning: result.feedback?.warning ?? "",
      suggestions: result.feedback?.suggestions ?? [],
    },
  };
}

/**
 * Map a zxcvbn score (0–4) to approximate bit-strength.
 *
 * Used for cost modeling in the PCWQ pipeline.
 * From the PCWQ paper's 5-class system:
 *   0 → ~8 bits (trivial)
 *   1 → ~16 bits (very weak)
 *   2 → ~28 bits (weak)
 *   3 → ~42 bits (fair)
 *   4 → ~64 bits (strong)
 *
 * @param score - zxcvbn score (0–4).
 * @returns Estimated bit-strength.
 */
export function scoreToBits(score: number): number {
  const bitStrengthMap: Record<number, number> = {
    0: 8,
    1: 16,
    2: 28,
    3: 42,
    4: 64,
  };
  return bitStrengthMap[Math.max(0, Math.min(4, score))] ?? 8;
}
