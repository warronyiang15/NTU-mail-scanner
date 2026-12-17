import { describe, expect, it } from 'vitest';
import { createQueue } from '../src/platforms/queue';

describe('createQueue', () => {
  it('never runs more jobs at once than allowed, and runs them all', async () => {
    const q = createQueue(2);
    let running = 0;
    let peak = 0;
    let done = 0;
    const finished = new Promise<void>((resolve) => {
      for (let i = 0; i < 7; i++) {
        q.push(async () => {
          running++;
          peak = Math.max(peak, running);
          await new Promise((r) => setTimeout(r, 5));
          running--;
          if (++done === 7) resolve();
        });
      }
    });
    await finished;
    expect(peak).toBe(2);
    expect(done).toBe(7);
  });

  it('keeps going after a job fails', async () => {
    const q = createQueue(1);
    const ran: number[] = [];
    await new Promise<void>((resolve) => {
      q.push(async () => {
        throw new Error('boom');
      });
      q.push(async () => {
        ran.push(2);
        resolve();
      });
    });
    expect(ran).toEqual([2]);
  });
});
