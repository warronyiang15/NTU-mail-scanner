import { describe, expect, it } from 'vitest';
import { levelOf, scoreSignals } from '../src/core/score';
import type { Signal } from '../src/core/types';

const sig = (category: Signal['category'], points: number): Signal => ({ id: `${category}.t`, category, points, title: 't' });

describe('scoreSignals', () => {
  it('auth passing cannot cancel content or link risk', () => {
    const v = scoreSignals([sig('auth', -3), sig('content', 3), sig('link', 2)], true);
    expect(v.score).toBe(5);
  });

  it('auth passing can cancel sender risk', () => {
    expect(scoreSignals([sig('auth', -3), sig('sender', 2)], true).score).toBe(0);
  });

  it('caps the score at 10 and sorts signals by weight', () => {
    const v = scoreSignals([sig('content', 1), sig('link', 5), sig('sender', 8)], true);
    expect(v.score).toBe(10);
    expect(v.signals.map((s) => s.points)).toEqual([8, 5, 1]);
  });

  it('maps scores to levels', () => {
    expect([0, 2, 3, 5, 6, 10].map(levelOf)).toEqual(['safe', 'safe', 'caution', 'caution', 'danger', 'danger']);
  });
});
