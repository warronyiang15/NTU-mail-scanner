import type { Category, Level, Signal, Verdict } from './types';

/**
 * Scoring parameters. The values are still under discussion, see docs/SPEC.md Q1/Q2.
 */
export const SCORING = {
  max: 10,
  /** score >= caution means "caution", score >= danger means "danger" */
  thresholds: { caution: 3, danger: 6 },
  /**
   * Groups: negative points can only offset positive points in the same group.
   * E.g. "SPF/DKIM/DMARC all pass" (negative auth points) can offset sender risk,
   * but not "the body asks for your password" or "suspicious link".
   * This avoids the weakness we found in iris.
   */
  groups: [['auth', 'sender'], ['content'], ['link'], ['attachment']] as Category[][],
};

export function levelOf(score: number): Level {
  if (score >= SCORING.thresholds.danger) return 'danger';
  if (score >= SCORING.thresholds.caution) return 'caution';
  return 'safe';
}

export function scoreSignals(signals: Signal[], authChecked: boolean): Verdict {
  let total = 0;
  for (const group of SCORING.groups) {
    const sum = signals
      .filter((s) => group.includes(s.category))
      .reduce((acc, s) => acc + s.points, 0);
    total += Math.max(0, sum); // each group is floored at 0
  }
  const score = Math.min(SCORING.max, Math.round(total));
  const sorted = [...signals].sort((a, b) => Math.abs(b.points) - Math.abs(a.points));
  return { score, level: levelOf(score), signals: sorted, authChecked };
}
