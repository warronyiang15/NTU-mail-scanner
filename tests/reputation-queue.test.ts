import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ReputationQueue, type Job } from '../src/reputation/queue';
import { MAX_FILE } from '../src/reputation/policy';

const API = 'https://www.virustotal.com/api/v3';
const NOW = Date.UTC(2025, 10, 15, 12);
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

function harness(stored: { quota?: unknown; uploads?: unknown } = {}) {
  const authorize = vi.fn(async (_job: Job): Promise<string | null> => 'key-sentinel');
  const invalidKey = vi.fn();
  const fetch = vi.fn<typeof globalThis.fetch>(async input => report('file', String(input).split('/').at(-1)!));
  const queue = new ReputationQueue({
    authorize, fetch, invalidKey,
    readQuota: async () => structuredClone(stored.quota),
    writeQuota: async state => { stored.quota = structuredClone(state); },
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
    expect(url).toEqual({ state: 'clear', date: NOW / 1000, total: 3, malicious: 0, suspicious: 0 });
    expect(await send(job(2))).toMatchObject({ state: 'clear' });
    expect(fetch.mock.calls).toMatchObject([
      [`${API}/urls/${Buffer.from(URL).toString('base64url')}`, { method: 'GET', body: undefined, credentials: 'omit',
        referrerPolicy: 'no-referrer', redirect: 'error', cache: 'no-store', headers: { 'x-apikey': 'key-sentinel' } }],
      [`${API}/files/${hash(2)}`, { method: 'GET', body: undefined }],
    ]);
    expect(stored.quota).toMatchObject({ requests: [expect.any(Number), expect.any(Number)], pauseUntil: 0 });
    expect(JSON.stringify(stored)).not.toMatch(/sentinel|example\.com/);
  });

  it('distinguishes a missing report, no opinion, stale detections and malformed responses', async () => {
    const { send, fetch } = harness();
    fetch.mockResolvedValueOnce(new Response(null, { status: 404 }));
    expect(await send(job(1))).toEqual({ state: 'missing' });
    fetch.mockResolvedValueOnce(report('file', hash(2), { harmless: 0, malicious: 0, suspicious: 0, undetected: 8 }));
    expect(await send(job(2))).toMatchObject({ state: 'unknown', total: 8 });
    const body = await report('file', hash(3), { harmless: 3, malicious: 1, suspicious: 0, undetected: 2 }).json();
    body.data.attributes.last_analysis_date -= 8 * DAY / 1000;
    fetch.mockResolvedValueOnce(Response.json(body));
    expect(await send(job(3))).toMatchObject({ state: 'stale', total: 6, malicious: 1 });
    fetch.mockResolvedValueOnce(report('file', hash(4), { harmless: -1, malicious: 0, suspicious: 0, undetected: 0 }));
    expect(await send(job(4))).toEqual({ state: 'failed' });
    expect(fetch.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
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
    expect(stored.uploads).toEqual([[request.value, NOW]]);
  });

  it('bounds pending analysis polling and does not resubmit it after a worker restart', async () => {
    const h = harness();
    const request = job(1, { kind: 'upload', bytes: Uint8Array.of(3) });
    h.fetch.mockResolvedValueOnce(analysis());
    h.fetch.mockImplementation(async () => analysis('in-progress'));
    const outstanding = h.send(request);
    await clock();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(await outstanding).toEqual({ state: 'unknown' });
    expect(h.fetch).toHaveBeenCalledTimes(4);
    await vi.advanceTimersByTimeAsync(60_000);
    const restarted = harness(h.stored);
    expect(await restarted.send(request)).toEqual({ state: 'skipped' });
    expect(restarted.fetch).not.toHaveBeenCalled();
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

  it('skips work that cannot fit inside the rolling daily quota or deadline', async () => {
    const quota = { requests: Array.from({ length: 500 }, (_, i) => NOW - (i + 1) * 150_000), pauseUntil: 0 };
    const { send, fetch } = harness({ quota });
    expect(await send(job(1))).toEqual({ state: 'skipped' });
    expect(fetch).not.toHaveBeenCalled();
  });

  it('honors Retry-After across worker restart without retrying the refused request', async () => {
    const first = harness();
    first.fetch.mockResolvedValueOnce(new Response(null, { status: 429, headers: { 'Retry-After': '180' } }));
    expect(await first.send(job(1))).toEqual({ state: 'skipped' });
    const restarted = harness(first.stored);
    expect(await restarted.send(job(2))).toEqual({ state: 'skipped' });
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
    expect(await hung).toEqual({ state: 'failed' });
    expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
    expect(await send(request)).toEqual({ state: 'skipped' });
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
    expect(await send(job(25))).toEqual({ state: 'skipped' });
    const priority = send(job(26, { priority: true }));
    expect(await waiting[1]).toEqual({ state: 'skipped' });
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
    expect(await send(job(7, { kind: 'upload', bytes: Uint8Array.of(3) }))).toEqual({ state: 'skipped' });
    queue.reset();
    expect(await Promise.all(large)).toEqual(Array(4).fill({ state: 'disabled' }));
    expect(fetch.mock.calls.length).toBeLessThanOrEqual(1);
  });
});
