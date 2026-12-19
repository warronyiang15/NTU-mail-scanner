import type { Category, Level, Signal, Verdict } from './types';

/**
 * Scoring parameters. The values are still under discussion, see docs/SPEC.md Q1/Q2.
 */
export const SCORING = {
  max: 10,
  /** score >= caution means "caution", score >= danger means "danger" */
  thresholds: { caution: 3, danger: 6 },
  pointValue: 1,
  caps: { content: 6, auth: 8 } as Partial<Record<Category, number>>,
};

export function levelOf(score: number): Level {
  if (score >= SCORING.thresholds.danger) return 'danger';
  if (score >= SCORING.thresholds.caution) return 'caution';
  return 'safe';
}

export function partScore(signals: Signal[], category: Category): number {
  const cap = SCORING.caps[category] ?? 0;
  const points = signals.filter((s) => s.category === category).reduce((acc, s) => acc + s.points, 0);
  return Math.min(cap, Math.max(0, points * SCORING.pointValue));
}

export function scoreSignals(signals: Signal[], authChecked: boolean): Verdict {
  const parts = Object.keys(SCORING.caps) as Category[];
  const total = parts.reduce((acc, category) => acc + partScore(signals, category), 0);
  const score = Math.min(SCORING.max, Math.round(total));
  const sorted = [...signals].sort((a, b) => Math.abs(b.points) - Math.abs(a.points));
  return { score, level: levelOf(score), signals: sorted, authChecked };
}
