import { describe, expect, it } from 'vitest';
import { levelOf, partScore, scoreSignals } from '../src/core/score';
import type { Signal } from '../src/core/types';

const sig = (category: Signal['category'], points: number): Signal => ({ id: `${category}.t`, category, points, title: 't' });

describe('scoreSignals (0–10)', () => {
  it('adds the points of each part', () => {
    expect(scoreSignals([sig('content', 3)], true).score).toBe(3);
    expect(scoreSignals([sig('auth', 2), sig('content', 1)], true).score).toBe(3);
  });

  it('caps content at 6 and auth at 8', () => {
    expect(partScore([sig('content', 5), sig('content', 4)], 'content')).toBe(6);
    expect(partScore([sig('auth', 5), sig('auth', 5)], 'auth')).toBe(8);
  });

  it('caps the total at 10 and sorts signals by weight', () => {
    const v = scoreSignals([sig('content', 1), sig('auth', 9), sig('content', 6)], true);
    expect(v.score).toBe(10);
    expect(v.signals.map((s) => s.points)).toEqual([9, 6, 1]);
  });

  it('lets negative points cancel only their own part', () => {
    expect(scoreSignals([sig('auth', -1), sig('content', 3)], true).score).toBe(3);
    expect(scoreSignals([sig('auth', 5), sig('auth', -1)], true).score).toBe(4);
    expect(scoreSignals([sig('auth', -1)], true).score).toBe(0);
  });

  it('does not count parts that have no cap yet (sender, link, attachment)', () => {
    expect(scoreSignals([sig('sender', 5), sig('link', 5), sig('attachment', 5)], true).score).toBe(0);
  });

  it('maps scores to levels', () => {
    expect([0, 2, 3, 5, 6, 10].map(levelOf)).toEqual(['safe', 'safe', 'caution', 'caution', 'danger', 'danger']);
  });
});
