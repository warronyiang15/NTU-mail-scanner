import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ReputationQueue, type Job } from '../src/reputation/queue';
import { MAX_FILE } from '../src/reputation/policy';

const API = 'https://www.virustotal.com/api/v3';
const NOW = Date.UTC(2025, 10, 15, 12);
const HOUR = 3_600_000;
const DAY = 86_400_000;
const URL = 'https://example.com/survey?page=2';
const ANALYSIS = 'test+abc/def=';
const hash = (i: number) => i.toString(16).padStart(64, '0');
const signal = () => new AbortController().signal;
const clock = () => vi.advanceTimersByTimeAsync(0);

function job(i: number, overrides: Partial<Job> = {}): Job {
  return { kind: 'hash', value: hash(i), priority: false, valid: () => true, ...overrides };
}

function report(type: 'url' | 'file', id: string, stats = { harmless: 2, malicious: 0, suspicious: 0, undetected: 1 }) {
  return Response.json({ data: { type, id, attributes: { url: URL, last_analysis_stats: stats, last_analysis_date: Date.now() / 1000 } } });
}

function analysis(status?: 'queued' | 'in-progress' | 'completed') {
  return Response.json({ data: { type: 'analysis', id: ANALYSIS, attributes: status === undefined ? undefined : {
    status, date: Date.now() / 1000, stats: { harmless: 4, malicious: 1, suspicious: 1, undetected: 3 },
  } } });
}

function harness(stored: { quota?: unknown; uploads?: unknown; reports?: unknown } = {}) {
  const authorize = vi.fn(async (_job: Job): Promise<string | null> => 'key-sentinel');
  const invalidKey = vi.fn();
  const fetch = vi.fn<typeof globalThis.fetch>(async input => report('file', String(input).split('/').at(-1)!));
  const queue = new ReputationQueue({
    authorize, fetch, invalidKey,
    readQuota: async () => structuredClone(stored.quota),
    writeQuota: async state => { stored.quota = structuredClone(state); },
    readReports: async () => structuredClone(stored.reports),
    writeReports: async state => { stored.reports = structuredClone(state); },
    readUploads: async () => structuredClone(stored.uploads),
    writeUploads: async state => { stored.uploads = structuredClone(state); },
  });
  const send = (request: Job) => queue.submit(request, signal());
  return { queue, send, fetch, authorize, invalidKey, stored };
}

describe('VirusTotal queue', () => {
  beforeEach(() => {
    vi.useFakeTimers({ now: NOW, toFake: ['Date', 'setTimeout', 'clearTimeout'] });
  });
  afterEach(() => vi.useRealTimers());

  it('uses the fixed GET routes with URL-safe IDs and isolated requests', async () => {
    const { send, fetch, stored } = harness();
    fetch.mockResolvedValueOnce(report('url', hash(1)));
    const url = await send(job(0, { kind: 'url', value: URL }));
    expect(url).toEqual({ state: 'clear', checkedAt: NOW / 1000, date: NOW / 1000, total: 3, assessed: 3, malicious: 0, suspicious: 0 });
    expect(await send(job(2))).toMatchObject({ state: 'clear' });
    expect(fetch.mock.calls).toMatchObject([
      [`${API}/urls/${Buffer.from(URL).toString('base64url')}`, { method: 'GET', body: undefined, credentials: 'omit',
        referrerPolicy: 'no-referrer', redirect: 'error', cache: 'no-store', headers: { 'x-apikey': 'key-sentinel' } }],
      [`${API}/files/${hash(2)}`, { method: 'GET', body: undefined }],
    ]);
    expect(stored.quota).toMatchObject({ requests: [expect.any(Number), expect.any(Number)], pauseUntil: 0 });
    expect(JSON.stringify(stored)).not.toMatch(/sentinel|example\.com/);
  });

  it('distinguishes a missing report, undetected engines, stale detections and malformed responses', async () => {
    const { send, fetch } = harness();
    fetch.mockResolvedValueOnce(new Response(null, { status: 404 }));
    expect(await send(job(1))).toEqual({ state: 'missing', checkedAt: NOW / 1000 });
    fetch.mockResolvedValueOnce(report('file', hash(2), { harmless: 0, malicious: 0, suspicious: 0, undetected: 8 }));
    expect(await send(job(2))).toMatchObject({ state: 'clear', total: 8, assessed: 8 });
    const body = await report('file', hash(3), { harmless: 3, malicious: 1, suspicious: 0, undetected: 2 }).json();
    body.data.attributes.last_analysis_date -= 8 * DAY / 1000;
    fetch.mockResolvedValueOnce(Response.json(body));
    expect(await send(job(3))).toMatchObject({ state: 'stale', total: 6, malicious: 1 });
    fetch.mockResolvedValueOnce(report('file', hash(4), { harmless: -1, malicious: 0, suspicious: 0, undetected: 0 }));
    expect(await send(job(4))).toEqual({ state: 'failed' });
    expect(fetch.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
  });

  it('reuses URL, missing hash and upload reports on unread revisits across worker restarts', async () => {
    const h = harness();
    const url = job(1, { kind: 'url', value: URL });
    const upload = job(2, { kind: 'upload', bytes: Uint8Array.of(1, 2, 3) });
    h.fetch.mockResolvedValueOnce(report('url', hash(1)))
      .mockResolvedValueOnce(new Response(null, { status: 404 }))
      .mockResolvedValueOnce(analysis()).mockResolvedValueOnce(analysis('completed'));
    const first = await h.send(url);
    const missing = await h.send(job(3));
    const pending = h.send(upload);
    await vi.advanceTimersByTimeAsync(5000);
    const result = await pending;
    expect(result).toMatchObject({ state: 'flagged', checkedAt: NOW / 1000 + 5 });
    expect(JSON.stringify(h.stored.reports)).not.toMatch(/sentinel|example|survey|page=|test\+abc/);
    const stored = structuredClone(h.stored);
    await vi.advanceTimersByTimeAsync(2 * DAY);
    const resumed = harness(h.stored);
    expect(await resumed.send(url)).toEqual(first);
    expect(await resumed.send(job(3))).toEqual(missing);
    expect(await resumed.send(upload)).toEqual(result);
    expect(h.stored).toEqual(stored);
    expect(resumed.fetch).not.toHaveBeenCalled();
    resumed.queue.reset();
    await vi.advanceTimersByTimeAsync(6 * DAY);
    expect(await resumed.send(url)).toMatchObject({ state: 'stale' });
    expect(await resumed.send(upload)).toMatchObject({ state: 'stale', malicious: 1 });
    expect(resumed.fetch).not.toHaveBeenCalled();
    resumed.fetch.mockResolvedValueOnce(analysis('completed'));
    expect(await resumed.send({ ...upload, refresh: true, bytes: undefined })).toMatchObject({ state: 'flagged' });
    expect(resumed.fetch.mock.calls.map(([, init]) => init?.method)).toEqual(['GET']);
  });

  it('keeps the last known warning across failed refreshes and rejects corrupted persisted reports', async () => {
    const h = harness();
    h.fetch.mockResolvedValueOnce(report('file', hash(1), { harmless: 0, malicious: 3, suspicious: 1, undetected: 0 }));
    const warning = await h.send(job(1));
    h.fetch.mockResolvedValueOnce(new Response(null, { status: 503 }));
    expect(await h.send(job(1, { refresh: true }))).toMatchObject({ state: 'failed' });
    const restarted = harness(h.stored);
    expect(await restarted.send(job(1))).toEqual(warning);
    expect(restarted.fetch).not.toHaveBeenCalled();
    const invalid = harness({ reports: [['hash:' + hash(1), { ...warning, state: 'clear', total: -1 }]] });
    expect(await invalid.send(job(1))).toMatchObject({ state: 'clear', total: 3 });
    expect(invalid.fetch).toHaveBeenCalledTimes(1);
  });

  it('rejects invalid JSON, mismatched reports and unsigned requests', async () => {
    const { send, fetch, authorize } = harness();
    fetch.mockResolvedValueOnce(new Response('non-json'));
    fetch.mockResolvedValueOnce(report('file', hash(9)));
    expect(await send(job(1))).toEqual({ state: 'failed' });
    expect(await send(job(2))).toEqual({ state: 'failed' });
    authorize.mockResolvedValueOnce(null);
    expect(await send(job(3))).toEqual({ state: 'disabled' });
    expect(await send(job(4, { value: '../test' }))).toEqual({ state: 'excluded' });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('uploads exact sliced bytes once and polls a fixed encoded analysis path under the shared quota', async () => {
    const { send, fetch, authorize, stored } = harness();
    const request = job(1, { kind: 'upload', bytes: Uint8Array.of(1, 3, 4, 2).subarray(1, 3) });
    fetch.mockResolvedValueOnce(analysis()).mockResolvedValueOnce(analysis('queued')).mockResolvedValueOnce(analysis('completed'));
    const first = send(request);
    const second = send({ ...request });
    await clock();
    expect(fetch).toHaveBeenCalledTimes(1);
    const [endpoint, init] = fetch.mock.calls[0]!;
    expect(endpoint).toBe(`${API}/files`);
    expect(init?.method).toBe('POST');
    const form = init?.body as FormData;
    expect([...form.keys()]).toEqual(['file']);
    const file = form.get('file') as File;
    expect(file.name).toBe('attachment.bin');
    expect([...new Uint8Array(await file.arrayBuffer())]).toEqual([3, 4]);
    await vi.advanceTimersByTimeAsync(15_000);
    expect(fetch.mock.calls.slice(1).map(([input]) => input)).toEqual(Array(2).fill(`${API}/analyses/${encodeURIComponent(ANALYSIS)}`));
    expect(await first).toMatchObject({ state: 'flagged', malicious: 1, suspicious: 1, total: 9 });
    expect(await second).toEqual(await first);
    expect(await send(request)).toEqual(await first);
    expect(authorize.mock.calls.filter(([candidate]) => candidate === request).length).toBeGreaterThanOrEqual(4);
    expect(stored.quota).toMatchObject({ requests: Array(3).fill(expect.any(Number)) });
    expect(stored.uploads).toEqual([[request.value, NOW, ANALYSIS]]);
  });

  it('bounds pending analysis polling and does not resubmit it after a worker restart', async () => {
    const h = harness();
    const request = job(1, { kind: 'upload', bytes: Uint8Array.of(3) });
    h.fetch.mockResolvedValueOnce(analysis());
    h.fetch.mockImplementation(async () => analysis('in-progress'));
    const outstanding = h.send(request);
    await clock();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(await outstanding).toEqual({ state: 'skipped', reason: 'processing' });
    expect(h.fetch).toHaveBeenCalledTimes(4);
    await vi.advanceTimersByTimeAsync(60_000);
    const restarted = harness(h.stored);
    restarted.fetch.mockResolvedValueOnce(analysis('completed'));
    expect(await restarted.send({ ...request, bytes: undefined, refresh: true })).toMatchObject({ state: 'flagged' });
    expect(restarted.fetch.mock.calls).toMatchObject([
      [`${API}/analyses/${encodeURIComponent(ANALYSIS)}`, { method: 'GET', body: undefined }],
    ]);
  });

  it('allows all three analysis polls when two other lookups exhaust the first window', async () => {
    const { send, fetch } = harness();
    await send(job(1));
    await send(job(2));
    fetch.mockResolvedValueOnce(analysis()).mockResolvedValueOnce(analysis('queued'))
      .mockResolvedValueOnce(analysis('in-progress')).mockResolvedValueOnce(analysis('completed'));
    const result = send(job(3, { kind: 'upload', bytes: Uint8Array.of(1) }));
    await vi.advanceTimersByTimeAsync(63_999);
    expect(fetch).toHaveBeenCalledTimes(4);
    await vi.advanceTimersByTimeAsync(15_001);
    expect(await result).toMatchObject({ state: 'flagged' });
    expect(fetch.mock.calls.map(([, init]) => init?.method)).toEqual(['GET', 'GET', 'POST', 'GET', 'GET', 'GET']);
  });

  it('never uploads when refreshing an absent, expired or ambiguous analysis', async () => {
    const { send, fetch } = harness({ uploads: [[hash(1), NOW - 30 * DAY, ANALYSIS], [hash(2), NOW]] });
    const refresh = (id: number) => send(job(id, { kind: 'upload', refresh: true }));
    expect(await refresh(1)).toEqual({ state: 'skipped', reason: 'expired' });
    expect(await refresh(2)).toEqual({ state: 'skipped', reason: 'duplicate' });
    expect(await refresh(3)).toEqual({ state: 'skipped', reason: 'expired' });
    expect(fetch).not.toHaveBeenCalled();
  });

  it('refreshes cached results and separates unsupported engines from completed assessments', async () => {
    const { send, fetch } = harness();
    const body = await report('file', hash(1)).json();
    body.data.attributes.last_analysis_stats = { timeout: 1, 'type-unsupported': 3, failure: 2 };
    fetch.mockResolvedValueOnce(Response.json(body));
    expect(await send(job(1))).toMatchObject({ state: 'unknown', total: 6, assessed: 0 });
    expect(await send(job(1, { refresh: true }))).toMatchObject({ state: 'clear', total: 3, assessed: 3 });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('charges lookups, uploads and polls against a minute window retained after restart', async () => {
    const first = harness();
    first.fetch.mockResolvedValueOnce(report('url', hash(1)));
    await first.send(job(1, { kind: 'url', value: URL }));
    await first.send(job(2));
    first.fetch.mockResolvedValueOnce(analysis()).mockResolvedValueOnce(analysis('completed'));
    const upload = first.send(job(3, { kind: 'upload', bytes: Uint8Array.of(3) }));
    await clock();
    await vi.advanceTimersByTimeAsync(5000);
    expect(await upload).toMatchObject({ state: 'flagged' });
    expect(first.fetch).toHaveBeenCalledTimes(4);

    const restarted = harness(first.stored);
    const fifth = restarted.send(job(5));
    await vi.advanceTimersByTimeAsync(54_999);
    expect(restarted.fetch).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(4001);
    expect(await fifth).toMatchObject({ state: 'clear' });
    expect(restarted.fetch).toHaveBeenCalledTimes(1);
  });

  it('shares a durable hourly limit across URLs and attachments and resets it at the next hour', async () => {
    const first = harness();
    const url = job(1, { kind: 'url', value: URL, hourlyLimit: 2 });
    const request = job(2, { hourlyLimit: 2 });
    const limit = { state: 'skipped', reason: 'hourly-limit', resetAt: (NOW + HOUR) / 1000 };
    first.fetch.mockResolvedValueOnce(report('url', hash(1)));
    expect(await first.send(url)).toMatchObject({ state: 'clear' });
    const results = await Promise.all([first.send(request), first.send({ ...request }), first.send(job(3, { hourlyLimit: 2 }))]);
    expect(results[0]).toMatchObject({ state: 'clear' });
    expect(results[1]).toEqual(results[0]);
    expect(results[2]).toEqual(limit);
    expect(first.fetch).toHaveBeenCalledTimes(2);

    const restarted = harness(first.stored);
    expect(await restarted.send(url)).toMatchObject({ state: 'clear' });
    expect(await restarted.send({ ...url, refresh: true })).toEqual(limit);
    await vi.advanceTimersByTimeAsync(HOUR - 1);
    expect(await restarted.send(job(3, { hourlyLimit: 2 }))).toEqual(limit);
    expect(restarted.fetch).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(await restarted.send(job(3, { hourlyLimit: 2 }))).toMatchObject({ state: 'clear' });
    expect(restarted.fetch).toHaveBeenCalledTimes(1);
  });

  it('completes upload polls at the hourly limit and never records a skipped upload as attempted', async () => {
    const { send, fetch, stored } = harness();
    const upload = job(1, { kind: 'upload', bytes: Uint8Array.of(1), hourlyLimit: 1 });
    const skipped = job(2, { ...upload, value: hash(2), bytes: Uint8Array.of(2) });
    fetch.mockResolvedValueOnce(analysis()).mockResolvedValueOnce(analysis('completed'));
    const pending = send(upload);
    await clock();
    expect(await send(skipped)).toMatchObject({ state: 'skipped', reason: 'hourly-limit' });
    expect(stored.uploads).toEqual([[hash(1), NOW, ANALYSIS]]);
    await vi.advanceTimersByTimeAsync(5000);
    expect(await pending).toMatchObject({ state: 'flagged' });
    const restarted = harness(stored);
    restarted.fetch.mockResolvedValueOnce(analysis('completed'));
    expect(await restarted.send({ ...upload, bytes: undefined, refresh: true })).toMatchObject({ state: 'flagged' });
    expect(restarted.fetch.mock.calls[0]?.[1]?.method).toBe('GET');
    await vi.advanceTimersByTimeAsync(HOUR - 5000);
    restarted.fetch.mockResolvedValueOnce(analysis()).mockResolvedValueOnce(analysis('completed'));
    const retried = restarted.send(skipped);
    await vi.advanceTimersByTimeAsync(5000);
    expect(await retried).toMatchObject({ state: 'flagged' });
    expect(restarted.fetch.mock.calls[1]?.[1]?.method).toBe('POST');
  });

  it('skips work that cannot fit inside the rolling daily quota or deadline', async () => {
    const quota = { requests: Array.from({ length: 500 }, (_, i) => NOW - (i + 1) * 150_000), pauseUntil: 0 };
    const { send, fetch } = harness({ quota });
    expect(await send(job(1))).toEqual({ state: 'skipped', reason: 'quota' });
    expect(fetch).not.toHaveBeenCalled();
  });

  it('honors Retry-After across worker restart without retrying the refused request', async () => {
    const first = harness();
    first.fetch.mockResolvedValueOnce(new Response(null, { status: 429, headers: { 'Retry-After': '180' } }));
    expect(await first.send(job(1))).toEqual({ state: 'skipped', reason: 'quota' });
    const restarted = harness(first.stored);
    expect(await restarted.send(job(2))).toEqual({ state: 'skipped', reason: 'quota' });
    expect(restarted.fetch).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(180_000);
    expect(await restarted.send(job(3))).toMatchObject({ state: 'clear' });
    expect(first.fetch).toHaveBeenCalledTimes(1);
  });

  it.each([401, 403])('stops dispatch on %s until reset', async status => {
    const { send, queue, fetch, invalidKey } = harness();
    fetch.mockResolvedValueOnce(new Response(null, { status }));
    const rejected = job(1);
    const reports = await Promise.all([send(rejected), send(job(2))]);
    expect(reports).toEqual([{ state: 'failed' }, { state: 'disabled' }]);
    expect(await send(job(3))).toEqual({ state: 'disabled' });
    expect(invalidKey).toHaveBeenCalledTimes(1);
    expect(invalidKey.mock.calls[0]?.[0]).toBe(rejected);
    expect(fetch).toHaveBeenCalledTimes(1);
    queue.reset();
    expect(await send(job(4))).toMatchObject({ state: 'clear' });
  });

  it('times out a hung upload and suppresses any later re-upload of its digest', async () => {
    const { send, fetch } = harness();
    fetch.mockImplementationOnce(() => new Promise(() => {}));
    const request = job(1, { kind: 'upload', bytes: Uint8Array.of(3) });
    const hung = send(request);
    await clock();
    const after = send(job(2));
    await vi.advanceTimersByTimeAsync(12_000);
    expect(await hung).toEqual({ state: 'failed', reason: 'timeout' });
    expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
    expect(await send(request)).toEqual({ state: 'skipped', reason: 'duplicate' });
    expect(await after).toMatchObject({ state: 'clear' });
    expect(fetch.mock.calls.map(([, init]) => init?.method)).toEqual(['POST', 'GET']);
  });

  it('coalesces independently cancelable callers and validates cache access', async () => {
    const { send, queue, fetch, authorize } = harness();
    let respond!: (response: Response) => void;
    fetch.mockImplementationOnce(() => new Promise(resolve => { respond = resolve; }));
    const closed = new AbortController();
    const first = queue.submit(job(1), closed.signal);
    await clock();
    const second = send(job(1));
    await clock();
    closed.abort();
    expect(await first).toEqual({ state: 'disabled' });
    expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(false);
    respond(report('file', hash(1)));
    expect(await second).toMatchObject({ state: 'clear' });
    authorize.mockResolvedValueOnce(null);
    expect(await send(job(1))).toEqual({ state: 'disabled' });
    expect(fetch).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(5 * 60_000);
    expect(await send(job(1))).toMatchObject({ state: 'clear' });
    expect(fetch).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(30 * DAY);
    expect(await send(job(1))).toMatchObject({ state: 'clear' });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('discards in-flight results on reset and lets a new caller request the same item', async () => {
    const { send, queue, fetch } = harness();
    let respond!: (response: Response) => void;
    fetch.mockImplementationOnce(() => new Promise(resolve => { respond = resolve; }));
    const first = send(job(1));
    await clock();
    queue.reset();
    expect(await first).toEqual({ state: 'disabled' });
    expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
    respond(report('file', hash(1), { harmless: 0, malicious: 1, suspicious: 0, undetected: 0 }));
    expect(await send(job(1))).toMatchObject({ state: 'clear' });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('does not join a canceled request when a new caller requests the same item', async () => {
    const { send, queue, fetch } = harness();
    const closed = new AbortController();
    fetch.mockImplementationOnce(() => new Promise(() => {}));
    const abandoned = queue.submit(job(1), closed.signal);
    await clock();
    closed.abort();
    const replacement = send(job(1));
    expect(await abandoned).toEqual({ state: 'disabled' });
    expect(await replacement).toMatchObject({ state: 'clear' });
    expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('reauthorizes queued jobs and every poll before any further request', async () => {
    const { send, fetch, authorize } = harness();
    const request = job(1, { kind: 'upload', bytes: Uint8Array.of(3) });
    fetch.mockResolvedValueOnce(analysis());
    const uploading = send(request);
    await clock();
    authorize.mockImplementation(async candidate => candidate === request ? null : 'key-sentinel');
    let allowed = true;
    const revoked = send(job(2, { valid: () => allowed }));
    allowed = false;
    expect(await revoked).toEqual({ state: 'disabled' });
    await vi.advanceTimersByTimeAsync(5000);
    expect(await uploading).toEqual({ state: 'disabled' });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(authorize.mock.calls.map(([candidate]) => candidate.kind)).toEqual(['upload', 'upload', 'hash', 'upload']);
  });

  it('dispatches opened requests ahead of waiting unread requests', async () => {
    const { send, fetch } = harness();
    let respond!: (response: Response) => void;
    fetch.mockImplementationOnce(() => new Promise(resolve => { respond = resolve; }));
    const first = send(job(1));
    await clock();
    const unread = send(job(2));
    const opened = send(job(3, { priority: true }));
    await clock();
    respond(report('file', hash(1)));
    await Promise.all([first, unread, opened]);
    expect(fetch.mock.calls.map(([input]) => input)).toEqual([1, 3, 2].map(i => `${API}/files/${hash(i)}`));
  });

  it('skips excess jobs and reserves queue space for a priority request', async () => {
    const { send, queue, fetch } = harness();
    fetch.mockImplementationOnce(() => new Promise(() => {}));
    const waiting = Array.from({ length: 24 }, (_, i) => send(job(i + 1)));
    await clock();
    expect(await send(job(25))).toEqual({ state: 'skipped', reason: 'capacity' });
    const priority = send(job(26, { priority: true }));
    expect(await waiting[1]).toEqual({ state: 'skipped', reason: 'capacity' });
    queue.reset();
    expect(await priority).toEqual({ state: 'disabled' });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('bounds upload memory and rejects empty and oversized upload bodies', async () => {
    const { send, fetch, queue } = harness();
    expect(await send(job(1, { kind: 'upload', bytes: new Uint8Array() }))).toEqual({ state: 'excluded' });
    expect(await send(job(2, { kind: 'upload', bytes: new Uint8Array(MAX_FILE + 1) }))).toEqual({ state: 'excluded' });
    fetch.mockImplementationOnce(() => new Promise(() => {}));
    const large = Array.from({ length: 4 }, (_, i) => send(job(i + 3, { kind: 'upload', bytes: new Uint8Array(MAX_FILE) })));
    expect(await send(job(7, { kind: 'upload', bytes: Uint8Array.of(3) }))).toEqual({ state: 'skipped', reason: 'capacity' });
    queue.reset();
    expect(await Promise.all(large)).toEqual(Array(4).fill({ state: 'disabled' }));
    expect(fetch.mock.calls.length).toBeLessThanOrEqual(1);
  });
});
