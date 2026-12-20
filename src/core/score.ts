import { UNSAFE_HTML_EVENT_HANDLER_ID } from './checks/active-html';
import type { Category, Level, Signal, Verdict } from './types';

/**
 * Scoring parameters. The values are still under discussion, see docs/SPEC.md Q1/Q2.
 */
export const SCORING = {
  max: 10,
  /** score >= caution means "caution", score >= danger means "danger" */
  thresholds: { caution: 3, danger: 6 },
  pointValue: 1,
  caps: { content: 6, auth: 8 },
};

export function levelOf(score: number): Level {
  if (score >= SCORING.thresholds.danger) return 'danger';
  if (score >= SCORING.thresholds.caution) return 'caution';
  return 'safe';
}

export function scoreSignals(signals: Signal[], authChecked: boolean): Verdict {
  const points: Record<Category, number> = { auth: 0, sender: 0, content: 0, link: 0, attachment: 0 };
  let contentFloor = 0;
  for (const signal of signals) {
    const value = signal.points * SCORING.pointValue;
    points[signal.category] += value;
    if (signal.id === UNSAFE_HTML_EVENT_HANDLER_ID) contentFloor = Math.max(contentFloor, value);
  }

  const authAndSender = Math.max(0, Math.min(points.auth, SCORING.caps.auth) + points.sender);
  const content = Math.max(contentFloor, Math.min(SCORING.caps.content, points.content));
  const total = authAndSender + content + Math.max(0, points.link) + Math.max(0, points.attachment);
  const score = Math.min(SCORING.max, Math.round(total));
  const sorted = [...signals].sort((a, b) => Math.abs(b.points) - Math.abs(a.points));
  return { score, level: levelOf(score), signals: sorted, authChecked };
}
