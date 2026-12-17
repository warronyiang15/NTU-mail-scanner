/**
 * Run async jobs with at most `concurrency` running at the same time.
 * Used to scan the message list without flooding the mail server.
 */
export function createQueue(concurrency: number) {
  const waiting: Array<() => Promise<void>> = [];
  let running = 0;

  const next = () => {
    while (running < concurrency && waiting.length > 0) {
      const job = waiting.shift()!;
      running++;
      job()
        .catch(() => {}) // jobs handle their own errors; never stop the queue
        .finally(() => {
          running--;
          next();
        });
    }
  };

  return {
    push(job: () => Promise<void>): void {
      waiting.push(job);
      next();
    },
    /** Drop the jobs that have not started yet (running ones finish normally) */
    clear(): void {
      waiting.length = 0;
    },
    /** Jobs waiting or running */
    get size(): number {
      return waiting.length + running;
    },
  };
}
