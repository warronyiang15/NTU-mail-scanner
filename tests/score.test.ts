import { describe, expect, it } from 'vitest';
import { levelOf, scoreSignals } from '../src/core/score';
import type { Signal } from '../src/core/types';

const sig = (category: Signal['category'], points: number): Signal => ({ id: `${category}.t`, category, points, title: 't' });

describe('scoreSignals (0–10)', () => {
  it('adds the points of each part', () => {
    expect(scoreSignals([sig('content', 3)], true).score).toBe(3);
    expect(scoreSignals([sig('auth', 2), sig('content', 1)], true).score).toBe(3);
  });

  it('caps content at 6 and auth at 8', () => {
    expect(scoreSignals([sig('content', 5), sig('content', 4)], true).score).toBe(6);
    expect(scoreSignals([sig('auth', 5), sig('auth', 5)], true).score).toBe(8);
    expect(scoreSignals([sig('auth', 9), sig('sender', 1)], true).score).toBe(9);
  });

  it('preserves the unsafe event handler score through the content cap', () => {
    const unsafeHtml = { ...sig('content', 9), id: 'content.unsafe-html-event-handler' };
    expect(scoreSignals([unsafeHtml, sig('content', -2), sig('auth', -1)], true).score).toBe(9);
    expect(scoreSignals([unsafeHtml, sig('link', 1)], false).score).toBe(10);
  });

  it('caps the total at 10 and sorts signals by weight', () => {
    const v = scoreSignals([sig('content', 1), sig('auth', 9), sig('content', 6)], true);
    expect(v.score).toBe(10);
    expect(v.signals.map((s) => s.points)).toEqual([9, 6, 1]);
  });

  it('lets authentication reassurance offset sender points within the same group', () => {
    expect(scoreSignals([sig('auth', -1), sig('sender', 3)], true).score).toBe(2);
    expect(scoreSignals([sig('auth', -3), sig('sender', 2), sig('content', 3), sig('link', 2), sig('attachment', 1)], true).score).toBe(6);
    expect(scoreSignals([sig('auth', 5), sig('auth', -1)], true).score).toBe(4);
    expect(scoreSignals([sig('auth', -1)], true).score).toBe(0);
  });

  it.each(['sender', 'link', 'attachment'] as const)('counts %s findings toward the verdict', (category) => {
    const verdict = scoreSignals([sig(category, 7)], true);
    expect(verdict).toMatchObject({ score: 7, level: 'danger' });
  });

  it('maps scores to levels', () => {
    expect([0, 2, 3, 5, 6, 10].map(levelOf)).toEqual(['safe', 'safe', 'caution', 'caution', 'danger', 'danger']);
  });
});
