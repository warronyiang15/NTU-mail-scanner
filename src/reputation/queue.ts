import { HASH, MAX_FILE, sha256 } from './policy';
import type { Mode, Report } from './types';

const API = 'https://www.virustotal.com/api/v3';
const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const MAX_JOBS = 24;
const MAX_CALLERS = 64;
const MAX_UPLOAD_MEMORY = 4 * MAX_FILE;
const JOB_TIMEOUT = 70_000;
const MAX_QUOTA_WAIT = 2 * MINUTE;
const REQUEST_TIMEOUT = 12_000;
const RESERVATION_WINDOW = 4_000;
const POLL_DELAYS = [5_000, 10_000, 15_000];
const CLOCK_SKEW = 5 * MINUTE;
const RETENTION = 30 * DAY;
const UPLOAD_LIMIT = 3000;
const CACHE_LIMIT = 2048;
const STALE_AFTER = 7 * DAY;
const MAX_PER_DAY = 500;

export interface Job {
  kind: Mode;
  value: string;
  bytes?: Uint8Array;
  refresh?: boolean;
  priority: boolean;
  valid: () => boolean;
}

interface QueueOptions {
  authorize: (job: Job) => Promise<string | null>;
  readQuota: () => Promise<unknown>;
  writeQuota: (value: unknown) => Promise<void>;
  readReports?: () => Promise<unknown>;
  writeReports?: (value: unknown) => Promise<void>;
  readUploads?: () => Promise<unknown>;
  writeUploads?: (value: unknown) => Promise<void>;
  invalidKey: (job: Job) => void;
  fetch?: typeof fetch;
  now?: () => number;
}

interface Caller {
  job: Job;
  signal: AbortSignal;
  finish: (report: Report) => void;
}

interface Entry {
  key: string;
  callers: Set<Caller>;
  controller: AbortController;
  deadline: number;
  maxDeadline: number;
  readyAt: number;
  analysis?: string;
  polls: number;
}

interface Quota {
  requests: number[];
  pauseUntil: number;
}

const object = (value: unknown): Record<string, unknown> | undefined =>
  value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;

const timestamp = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;

const digest = (value: unknown): value is string => typeof value === 'string' && value.length === 64 && HASH.test(value);

function readQuota(value: unknown): Quota {
  if (value === undefined) return { requests: [], pauseUntil: 0 };
  const q = object(value);
  if (!q || !Array.isArray(q.requests) || q.requests.length > MAX_PER_DAY ||
      !q.requests.every(timestamp) || !timestamp(q.pauseUntil)) throw new Error('Invalid quota state');
  return { requests: q.requests.slice().sort((a, b) => a - b), pauseUntil: q.pauseUntil };
}

interface Upload {
  at: number;
  analysis?: string;
}

const analysisId = (id: unknown): id is string =>
  typeof id === 'string' && /^[A-Za-z0-9+/_-]{1,240}={0,2}$/.test(id);

function readUploads(value: unknown): Map<string, Upload> {
  if (value === undefined) return new Map();
  if (!Array.isArray(value) || value.length > UPLOAD_LIMIT) throw new Error('Invalid upload state');
  const uploads = new Map<string, Upload>();
  for (const row of value) {
    if (!Array.isArray(row) || !digest(row[0]) || !timestamp(row[1]) ||
        !(row.length === 2 || (row.length === 3 && analysisId(row[2])))) throw new Error('Invalid upload state');
    uploads.set(row[0], { at: row[1], analysis: row[2] });
  }
  return uploads;
}

function nextQuotaTime(quota: Quota, now: number): number {
  quota.requests = quota.requests.filter(time => time > now - DAY);
  const minute = quota.requests.at(-4);
  const day = quota.requests.length >= MAX_PER_DAY ? quota.requests[0] : undefined;
  return Math.max(quota.pauseUntil, minute === undefined ? 0 : minute + MINUTE, day === undefined ? 0 : day + DAY);
}

function retryTime(value: string | null, now: number): number {
  if (!value) return now + MINUTE;
  const after = /^\d+$/.test(value) ? now + Number(value) * 1000 : Date.parse(value);
  return timestamp(after) ? Math.max(now + 1000, after) : now + MINUTE;
}

function live(caller: Caller): boolean {
  return !caller.signal.aborted && caller.job.valid();
}

function priority(entry: Entry): boolean {
  return [...entry.callers].some(caller => caller.job.priority && live(caller));
}

function urlId(value: string): string {
  const bytes = new TextEncoder().encode(value);
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function age(report: Report, now: number): Report {
  const date = report.date ?? report.checkedAt;
  return date !== undefined && now - date * 1000 > STALE_AFTER
    ? { ...report, state: 'stale' } : { ...report };
}

const CATEGORIES = new Set(['harmless', 'malicious', 'suspicious', 'undetected', 'timeout', 'confirmed-timeout', 'failure', 'type-unsupported']);

function parseReport(stats: unknown, date: unknown, now: number): Report {
  const counts = object(stats);
  if (!counts || !timestamp(date) || date === 0 || date * 1000 > now + CLOCK_SKEW) return { state: 'failed' };
  let total = 0;
  for (const [category, count] of Object.entries(counts)) {
    if (!CATEGORIES.has(category) || !timestamp(count) || count > 1000) return { state: 'failed' };
    total += count;
  }
  const { malicious = 0, suspicious = 0, harmless = 0, undetected = 0 } = counts as Record<string, number>;
  const assessed = harmless + undetected + malicious + suspicious;
  const state = malicious || suspicious ? 'flagged' : assessed ? 'clear' : 'unknown';
  return age({ state, malicious, suspicious, total, assessed, date }, now);
}

function storedReports(raw: unknown, now: number): Map<string, Report> {
  const cache = new Map<string, Report>();
  if (!Array.isArray(raw) || raw.length > CACHE_LIMIT) return cache;
  for (const row of raw) {
    if (!Array.isArray(row) || typeof row[0] !== 'string' || !/^(?:upload|hash|url):[a-f0-9]{64}$/.test(row[0])) continue;
    const report = object(row[1]);
    if (!report) continue;
    const { checkedAt, date, malicious, suspicious, total, assessed } = report;
    if (!timestamp(checkedAt) || checkedAt * 1000 > now + CLOCK_SKEW || checkedAt * 1000 <= now - RETENTION) continue;
    if (report.state === 'missing') {
      cache.set(row[0], { checkedAt, state: 'missing' });
      continue;
    }
    if (!timestamp(date) || !date || date * 1000 > now + CLOCK_SKEW ||
        !timestamp(malicious) || !timestamp(suspicious) || !timestamp(assessed) || !timestamp(total) ||
        malicious + suspicious > assessed || assessed > total || total > 1000 * CATEGORIES.size) continue;
    const state = malicious || suspicious ? 'flagged' : assessed ? 'clear' : 'unknown';
    cache.set(row[0], { state, date, checkedAt, malicious, suspicious, assessed, total });
  }
  return cache;
}

class RequestTimeout extends Error {}

export class ReputationQueue {
  private readonly entries = new Map<string, Entry>();
  private cache = new Map<string, Report>();
  private loaded?: Promise<void>;
  private readonly now: () => number;
  private readonly fetch: typeof fetch;
  private quota?: Quota;
  private uploads?: Map<string, Upload>;
  private running?: Entry;
  private timer?: ReturnType<typeof setTimeout>;
  private pumping = false;
  private keyFailed = false;
  private generation = 0;
  private callers = 0;
  private uploadBytes = 0;

  constructor(private readonly options: QueueOptions) {
    this.now = options.now ?? Date.now;
    this.fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  }

  async submit(job: Job, signal: AbortSignal): Promise<Report> {
    const size = job.kind === 'upload' ? job.bytes?.byteLength ?? 0 : 0;
    if (this.keyFailed || signal.aborted || !job.valid()) return { state: 'disabled' };
    if (job.kind === 'url' ? job.value.length > 4096 || !/^https?:\/\//.test(job.value) : !digest(job.value)) {
      return { state: 'excluded' };
    }
    if (job.kind === 'upload' && ((!job.refresh && !size) || size > MAX_FILE)) return { state: 'excluded' };
    if (this.callers >= MAX_CALLERS || this.uploadBytes + size > MAX_UPLOAD_MEMORY) return { state: 'skipped', reason: 'capacity' };
    this.callers++;
    this.uploadBytes += size;
    const generation = this.generation;
    try {
      if (!await this.options.authorize(job) || this.keyFailed || generation !== this.generation ||
          signal.aborted || !job.valid()) return { state: 'disabled' };
      const key = job.kind === 'url' ? 'url:' + await sha256(new TextEncoder().encode(job.value)) : job.kind + ':' + job.value;
      if (this.options.readReports && generation === this.generation) {
        this.loaded ??= this.options.readReports().then(raw => {
          if (generation === this.generation) this.cache = storedReports(raw, this.now());
        });
        await this.loaded;
      }
      if (generation !== this.generation || this.keyFailed || signal.aborted || !job.valid()) return { state: 'disabled' };
      return await this.enqueue(job, signal, key);
    } catch {
      return { state: 'failed' };
    } finally {
      this.callers--;
      this.uploadBytes -= size;
    }
  }

  forgetUploads(): void {
    this.uploads = new Map();
    this.cache.clear();
    this.loaded = undefined;
  }

  reset(): void {
    this.generation++;
    this.keyFailed = false;
    this.cache.clear();
    this.loaded = undefined;
    this.cancelEntries();
  }

  private enqueue(job: Job, signal: AbortSignal, key: string): Promise<Report> {
    const now = this.now();
    const cached = this.cache.get(key);
    if (!job.refresh && cached?.checkedAt !== undefined && cached.checkedAt * 1000 > now - RETENTION) {
      return Promise.resolve(age(cached, now));
    }
    let entry = this.entries.get(key);
    if (!entry) {
      if (this.entries.size >= MAX_JOBS) {
        const lower = job.priority && [...this.entries.values()].find(candidate =>
          candidate !== this.running && !candidate.analysis && !priority(candidate));
        if (!lower) return Promise.resolve({ state: 'skipped', reason: 'capacity' });
        this.finish(lower, { state: 'skipped', reason: 'capacity' });
      }
      entry = { key, callers: new Set(), controller: new AbortController(), deadline: now + JOB_TIMEOUT,
        maxDeadline: now + JOB_TIMEOUT + MAX_QUOTA_WAIT, readyAt: now, polls: 0 };
      this.entries.set(key, entry);
    }
    const watched = entry;
    return new Promise(resolve => {
      const abort = () => {
        caller.finish({ state: 'disabled' });
        if (!watched.callers.size) {
          watched.controller.abort();
          this.finish(watched, { state: 'disabled' });
        }
        this.wake();
      };
      const caller: Caller = {
        job, signal,
        finish: report => {
          signal.removeEventListener('abort', abort);
          watched.callers.delete(caller);
          resolve(report);
        },
      };
      watched.callers.add(caller);
      signal.addEventListener('abort', abort, { once: true });
      this.wake();
    });
  }

  private finish(entry: Entry, report: Report): void {
    if (this.entries.get(entry.key) === entry) this.entries.delete(entry.key);
    for (const caller of entry.callers) caller.finish(live(caller) ? { ...report } : { state: 'disabled' });
  }

  private cancelEntries(): void {
    clearTimeout(this.timer);
    this.timer = undefined;
    for (const entry of this.entries.values()) {
      entry.controller.abort();
      this.finish(entry, { state: 'disabled' });
    }
  }

  private wake(): void {
    if (this.pumping) return;
    clearTimeout(this.timer);
    this.timer = undefined;
    this.pumping = true;
    queueMicrotask(() => void this.pump());
  }

  private async pump(): Promise<void> {
    try {
      while (this.entries.size > 0 && !this.keyFailed) {
        this.quota ??= readQuota(await this.options.readQuota());
        const now = this.now();
        const allowedAt = nextQuotaTime(this.quota, now);
        const ready: Entry[] = [];
        let wakeAt = Infinity;
        for (const entry of this.entries.values()) {
          for (const caller of entry.callers) if (!live(caller)) caller.finish({ state: 'disabled' });
          if (!entry.callers.size) {
            this.finish(entry, { state: 'disabled' });
            continue;
          }
          const start = Math.max(entry.readyAt, allowedAt);
          // Preserve poll time when a rolling minute window delays upload work.
          if (entry.key.startsWith('upload:') && allowedAt > Math.max(now, entry.readyAt) && allowedAt - now <= MINUTE + RESERVATION_WINDOW) {
            const wait = allowedAt - Math.max(now, entry.readyAt);
            entry.deadline = Math.min(entry.maxDeadline, entry.deadline + wait);
            entry.readyAt = allowedAt;
          }
          if (Math.max(start, now) >= entry.deadline) {
            this.finish(entry, { state: 'skipped', reason: allowedAt >= entry.deadline ? 'quota' : 'timeout' });
          } else if (start <= now) ready.push(entry);
          else wakeAt = Math.min(wakeAt, start);
        }
        const entry = ready.find(priority) ?? ready[0];
        if (!entry) {
          if (wakeAt < Infinity) this.timer = setTimeout(() => this.wake(), wakeAt - now);
          break;
        }
        this.running = entry;
        try {
          const result = await this.dispatch(entry, this.quota);
          if (result && !entry.controller.signal.aborted && this.entries.get(entry.key) === entry) {
            if (['clear', 'flagged', 'missing', 'stale', 'unknown'].includes(result.state) &&
                [...entry.callers].some(live)) await this.remember(entry.key, result);
            this.finish(entry, result);
          }
        } catch (error) {
          this.finish(entry, error instanceof RequestTimeout ? { state: 'failed', reason: 'timeout' } : { state: 'failed' });
        } finally {
          this.running = undefined;
        }
      }
    } catch {
      for (const entry of this.entries.values()) this.finish(entry, { state: 'failed' });
    } finally {
      this.pumping = false;
    }
  }

  private async remember(key: string, report: Report): Promise<void> {
    const now = this.now();
    report.checkedAt = Math.floor(now / 1000);
    for (const [id, prior] of this.cache) {
      if (prior.checkedAt === undefined || prior.checkedAt * 1000 <= now - RETENTION) this.cache.delete(id);
    }
    this.cache.delete(key);
    this.cache.set(key, report);
    if (this.cache.size > CACHE_LIMIT) this.cache.delete(this.cache.keys().next().value!);
    await this.options.writeReports?.([...this.cache]).catch(() => {});
  }

  private async dispatch(entry: Entry, quota: Quota): Promise<Report | undefined> {
    const first = [...entry.callers].find(live);
    if (!first || entry.controller.signal.aborted) return { state: 'disabled' };
    const { kind, value } = first.job;
    if (kind === 'upload' && !entry.analysis) {
      const blocked = await this.prepareUpload(entry, first.job);
      if (blocked) return blocked;
    }
    const uploading = kind === 'upload' && !entry.analysis;
    if (entry.controller.signal.aborted) return { state: 'disabled' };

    // Reserve durably before dispatch so a worker restart cannot reset the window.
    const until = this.now() + RESERVATION_WINDOW;
    quota.requests.push(Math.max(until, quota.requests.at(-1) ?? 0));
    await this.options.writeQuota({ ...quota, requests: [...quota.requests] });
    for (const caller of entry.callers) {
      if (entry.controller.signal.aborted) return { state: 'disabled' };
      if (!live(caller)) continue;
      if (uploading && (caller.job.refresh || !caller.job.bytes)) continue;
      const key = await this.options.authorize(caller.job);
      if (!key || !live(caller)) {
        caller.finish({ state: 'disabled' });
        continue;
      }
      if (entry.controller.signal.aborted) return { state: 'disabled' };
      const method = uploading ? 'POST' : 'GET';
      const path = entry.analysis ? `/analyses/${encodeURIComponent(entry.analysis)}`
        : kind === 'url' ? `/urls/${urlId(value)}` : uploading ? '/files' : `/files/${value}`;
      let body: FormData | undefined;
      if (uploading) {
        body = new FormData();
        body.set('file', new Blob([new Uint8Array(caller.job.bytes!)]), 'attachment.bin');
      }
      const now = this.now();
      if (now >= entry.deadline || now > until) return { state: 'skipped', reason: 'timeout' };
      const { status, payload, retryAfter } = await this.request(entry, path, method, key, body);
      if (entry.controller.signal.aborted) return { state: 'disabled' };
      if (status === 401 || status === 403) {
        this.finish(entry, { state: 'failed' });
        this.keyFailed = true;
        this.cache.clear();
        this.cancelEntries();
        this.options.invalidKey(caller.job);
        return;
      }
      if (status === 429) {
        quota.pauseUntil = Math.max(quota.pauseUntil, retryTime(retryAfter, this.now()));
        await this.options.writeQuota({ ...quota, requests: [...quota.requests] });
        return { state: 'skipped', reason: 'quota' };
      }
      if (status === 404 && entry.analysis) return { state: 'skipped', reason: 'expired' };
      if (status === 404 && kind !== 'upload') return { state: 'missing' };
      if (status < 200 || status >= 300) return { state: 'failed' };
      const report = this.process(entry, kind, value, payload);
      if (uploading && entry.analysis) {
        const record = this.uploads?.get(value);
        if (record) {
          record.analysis = entry.analysis;
          await this.persistUploads();
        }
      }
      return report;
    }
    return { state: 'disabled' };
  }

  private async persistUploads() {
    const rows = Array.from(this.uploads!, ([hash, { at, analysis }]) =>
      analysis ? [hash, at, analysis] : [hash, at]);
    await this.options.writeUploads?.(rows);
  }

  private async prepareUpload(entry: Entry, { value, refresh }: Job): Promise<Report | undefined> {
    if (!this.uploads) {
      const stored = await this.options.readUploads?.();
      if (entry.controller.signal.aborted) return { state: 'disabled' };
      this.uploads ??= readUploads(stored);
    }
    const cutoff = this.now() - RETENTION;
    for (const [key, record] of this.uploads) if (record.at <= cutoff) this.uploads.delete(key);
    const prior = this.uploads.get(value);
    if (prior?.analysis) {
      entry.analysis = prior.analysis;
      return;
    }
    if (prior) return { state: 'skipped', reason: 'duplicate' };
    if (refresh) return { state: 'skipped', reason: 'expired' };
    if (this.uploads.size >= UPLOAD_LIMIT) return { state: 'skipped', reason: 'capacity' };
    // Record the attempt before sending. Ambiguous failures never trigger a new POST.
    this.uploads.set(value, { at: this.now() });
    await this.persistUploads();
  }

  private async request(entry: Entry, path: string, method: string, key: string, body?: FormData) {
    const controller = new AbortController();
    const signal = entry.controller.signal;
    const cancel = () => controller.abort();
    signal.addEventListener('abort', cancel, { once: true });
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; cancel(); }, Math.min(REQUEST_TIMEOUT, entry.deadline - this.now()));
    const canceled = new Promise<never>((_, reject) => {
      controller.signal.addEventListener('abort', () => reject(new Error('Request canceled')), { once: true });
    });
    try {
      return await Promise.race([canceled, (async () => {
        const response = await this.fetch(`${API}${path}`, {
          method, body, signal: controller.signal,
          headers: { 'x-apikey': key, accept: 'application/json' },
          redirect: 'error', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
        });
        if (controller.signal.aborted || response.redirected) throw new Error('Discarded response');
        const retryAfter = response.headers.get('Retry-After');
        if (!response.ok) void response.body?.cancel().catch(() => {});
        const payload: unknown = response.ok ? await response.json() : undefined;
        return { status: response.status, payload, retryAfter };
      })()]);
    } catch (error) {
      if (timedOut) throw new RequestTimeout();
      throw error;
    } finally {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
    }
  }

  private process(entry: Entry, kind: Mode, value: string, payload: unknown): Report | undefined {
    const data = object(object(payload)?.data);
    const attrs = object(data?.attributes);
    if (kind !== 'upload') {
      if (data?.type !== (kind === 'url' ? 'url' : 'file') || !attrs) return { state: 'failed' };
      if (kind === 'url' ? !digest(data.id) || attrs.url !== value : data.id !== value) return { state: 'failed' };
      return parseReport(attrs.last_analysis_stats, attrs.last_analysis_date, this.now());
    }
    if (data?.type !== 'analysis' || !analysisId(data.id)) {
      return { state: 'failed' };
    }
    if (entry.analysis) {
      if (data.id !== entry.analysis || !attrs) return { state: 'failed' };
      const fileInfo = object(object(object(payload)?.meta)?.file_info);
      if (fileInfo && fileInfo.sha256 !== value) return { state: 'failed' };
      if (attrs.status === 'completed') return parseReport(attrs.stats, attrs.date, this.now());
      if (attrs.status !== 'queued' && attrs.status !== 'in-progress') return { state: 'failed' };
    }
    entry.analysis = data.id;
    const delay = POLL_DELAYS[entry.polls++];
    if (delay === undefined) return { state: 'skipped', reason: 'processing' };
    entry.readyAt = this.now() + delay;
  }
}
