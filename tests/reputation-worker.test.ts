import { afterEach, expect, it, vi } from 'vitest';
import { OFF, PORT, type Options, type RequestItem, type Scope } from '../src/reputation/types';
import { sha256 } from '../src/reputation/policy';

const popup = { id: 'own', url: 'chrome-extension://own/popup/popup.html' };
const mail = { id: 'own', tab: { id: 3 }, frameId: 0, url: 'https://wmail1.cc.ntu.edu.tw/rc/' };
const secret = 'c'.repeat(64);
const hash: RequestItem = { kind: 'hash', index: 0, size: 3, value: 'a'.repeat(64) };

async function worker() {
  vi.resetModules();
  const storage: Record<string, unknown> = {};
  const keys: string[] = [];
  const storageChanged = vi.fn();
  const connect = vi.fn();
  const receive = vi.fn();
  const restrict = vi.fn(async () => {});
  const area = {
    setAccessLevel: restrict,
    getKeys: async () => Object.keys(storage),
    get: async () => ({ ...storage }),
    set: async (patch: Record<string, unknown>) => {
      Object.assign(storage, patch);
      storageChanged.mock.calls[0]![0](patch, 'local');
    },
    remove: async (keys: string[]) => { for (const key of keys) delete storage[key]; },
  };
  const contains = vi.fn(async () => true);
  const notify = vi.fn(async () => {});
  const fetch = vi.fn<typeof globalThis.fetch>(async () => new Response('', { status: 404 }));
  vi.stubGlobal('fetch', fetch);
  vi.stubGlobal('chrome', {
    storage: { local: area, session: { ...area, remove: vi.fn() }, onChanged: { addListener: storageChanged } },
    runtime: {
      id: 'own', getURL: (path: string) => 'chrome-extension://own/' + path,
      onConnect: { addListener: connect }, onMessage: { addListener: receive }, sendMessage: notify,
    },
    tabs: { query: async () => [] },
    permissions: { contains, remove: vi.fn(), onAdded: { addListener: vi.fn() }, onRemoved: { addListener: vi.fn() } },
  });
  await import('../src/reputation/worker');
  const message = receive.mock.calls[0]![0];
  const ask = (msg: unknown, sender = popup) => new Promise<any>(resolve => {
    if (message(msg, sender, resolve) !== true) resolve(undefined);
  });
  const save = (options: Options, key = secret) => ask({ type: 'vt/save', key, options });
  const read = async () => (await ask({ type: 'settings/read' }, mail)).settings;
  async function dispatch(item: RequestItem, overrides: Partial<Scope> = {}, sender = mail, recheck = true) {
    const scope = { source: 'list', id: 'INBOX/23', revision: (await read()).vt.revision, complete: true, ...overrides };
    const onMessage = vi.fn();
    const onDisconnect = vi.fn();
    return new Promise<string>(resolve => {
      const disconnect = () => resolve('disconnected');
      connect.mock.calls[0]![0]({
        name: PORT, sender, disconnect,
        onMessage: { addListener: onMessage }, onDisconnect: { addListener: onDisconnect },
        postMessage(msg: { check?: string; report?: { state: string; choiceKey?: string } }) {
          if (msg.report?.choiceKey) keys.push(msg.report.choiceKey);
          if (msg.report) return resolve(msg.report.state);
          if (msg.check && recheck) onMessage.mock.calls[0]![0]({ check: msg.check });
          else { onDisconnect.mock.calls[0]![0](); disconnect(); }
        },
      });
      onMessage.mock.calls[0]?.[0]({ item: { ...item }, scope });
    });
  }
  return { keys, storage, restrict, fetch, notify, contains, save, read, ask, dispatch };
}

afterEach(() => { vi.unstubAllGlobals(); vi.resetModules(); });

it('protects credentials and exposes only validated non-secret settings', async () => {
  const w = await worker();
  expect(w.restrict).toHaveBeenCalledWith({ accessLevel: 'TRUSTED_CONTEXTS' });
  expect((await w.read()).vt.ready).toBe(false);
  expect(await w.ask({ type: 'vt/save', key: secret, options: OFF }, mail)).toBeUndefined();
  expect(await w.ask({ type: 'settings/read' }, { ...mail, id: 'wrong' })).toBeUndefined();
  w.contains.mockResolvedValue(false);
  expect(await w.save({ ...OFF, enabled: true, urls: true })).toBe(false);
  expect(w.storage.vtKey).toBeUndefined();
  w.contains.mockResolvedValue(true);
  expect(await w.save({ ...OFF, enabled: true, hashes: true })).toBe(true);
  expect((await w.read()).vt.ready).toBe(true);
  expect(JSON.stringify([await w.read(), w.notify.mock.calls])).not.toContain(secret);
  w.storage.vt = { ...OFF, enabled: true, uploads: true, extensions: ['*'] };
  expect((await w.read()).vt.ready).toBe(false);
  await w.ask({ type: 'vt/save', forget: true });
  expect(w.storage.vtKey).toBeUndefined();
  expect(w.fetch).not.toHaveBeenCalled();
});

it('rejects stale message IDs, wrong frames, revoked access and disallowed modes before dispatch', async () => {
  const w = await worker();
  await w.save({ ...OFF, enabled: true, hashes: true });
  const old = (await w.read()).vt.revision;
  await w.save({ ...OFF, enabled: true, hashes: true });
  expect(await w.dispatch(hash, { revision: old })).toBe('excluded');
  expect(await w.dispatch(hash, { complete: false })).toBe('excluded');
  expect(await w.dispatch(hash, {}, { ...mail, frameId: 4 })).toBe('disconnected');
  const opened = { ...mail, url: mail.url + '?_task=mail&_action=show&_uid=99&_mbox=INBOX' };
  expect(await w.dispatch(hash, { source: 'open' }, opened)).toBe('disconnected');
  expect(await w.dispatch({ ...hash, kind: 'upload', filename: 'doc.pdf', data: 'YWJj' })).toBe('excluded');
  expect(await w.dispatch({ ...hash, value: 'invalid' })).toBe('excluded');
  expect(await w.dispatch(hash, {}, mail, false)).toBe('disconnected');
  w.contains.mockResolvedValue(false);
  expect(await w.dispatch(hash)).toBe('excluded');
  expect(w.fetch).not.toHaveBeenCalled();
});

it('never upgrades a missing hash report and rejects files outside exact upload consent', async () => {
  const w = await worker();
  await w.save({ ...OFF, enabled: true, hashes: true });
  expect(await w.dispatch(hash)).toBe('missing');
  expect(w.fetch).toHaveBeenCalledTimes(1);
  expect(w.fetch.mock.calls[0]?.[1]?.method).toBe('GET');
  await w.save({ ...OFF, enabled: true, uploads: true, extensions: ['pdf'] });
  const upload: RequestItem = { ...hash, kind: 'upload', filename: 'a.PDF', mimeType: 'application/pdf', data: 'YWJj' };
  expect(await w.dispatch(hash)).toBe('excluded');
  expect(await w.dispatch(upload)).toBe('excluded');
  upload.value = await sha256(new TextEncoder().encode('abc'));
  expect(await w.dispatch({ ...upload, filename: 'a.PDF.exe' })).toBe('excluded');
  expect(w.fetch).toHaveBeenCalledTimes(1);
  expect(await w.dispatch(upload)).toBe('failed');
  expect(w.fetch.mock.calls[1]?.[1]?.method).toBe('POST');
});

it('rechecks privacy exclusions and does not return request secrets', async () => {
  const w = await worker();
  await w.save({ ...OFF, enabled: true, urls: true, urlMode: 'always' });
  expect(await w.dispatch({ kind: 'url', index: 0, value: 'https://abc:password@example.com/' })).toBe('excluded');
  expect(await w.dispatch({ kind: 'url', index: 0, value: 'https://example.com/news' })).toBe('missing');
  expect(w.fetch).toHaveBeenCalledTimes(1);
  expect(JSON.stringify(w.storage.vtQuota)).not.toMatch(/news|example|token|reset/);
});

it('rechecks URL category grants and strips retired upload categories on read and save', async () => {
  const w = await worker();
  const options = { ...OFF, enabled: true, urls: true, uploads: true, extensions: ['iso', 'reg', 'txt'] };
  expect(await w.save({ ...options, urlMode: 'always' })).toBe(true);
  expect(w.storage.vt).toMatchObject({ extensions: ['txt'], urlMode: 'always' });
  const item: RequestItem = { kind: 'url', index: 0, value: 'https://example.com/article?utm_source=news' };
  expect(await w.dispatch(item)).toBe('missing');
  expect(await w.dispatch({ ...item, value: 'https://user:secret@example.com/' })).toBe('excluded');
  w.storage.vt = { ...options, extensions: ['iso', 'reg'] };
  expect((await w.read()).vt).toMatchObject({ uploads: false, extensions: [] });
  expect(await w.dispatch(item)).toBe('excluded');
  expect(w.fetch).toHaveBeenCalledTimes(1);
});

it('refresh cannot start a new upload and only resumes an accepted analysis by ID', async () => {
  const w = await worker();
  await w.save({ ...OFF, enabled: true, uploads: true, extensions: ['txt'] });
  const refresh: RequestItem = { ...hash, kind: 'upload', filename: 'training.txt', mimeType: 'text/plain', refresh: true };
  expect(await w.dispatch({ ...refresh, data: 'YWJj' })).toBe('excluded');
  expect(await w.dispatch(refresh)).toBe('skipped');
  expect(w.fetch).not.toHaveBeenCalled();
  const resumed = await worker();
  await resumed.save({ ...OFF, enabled: true, uploads: true, extensions: ['txt'] });
  resumed.storage.vtUploads = [[hash.value, Date.now(), 'accepted123']];
  expect(await resumed.dispatch(refresh)).toBe('skipped');
  expect(resumed.fetch).toHaveBeenCalledTimes(1);
  expect(resumed.fetch.mock.calls[0]![0]).toBe('https://www.virustotal.com/api/v3/analyses/accepted123');
  expect(resumed.fetch.mock.calls[0]![1]?.method).toBe('GET');
});

it('applies hash selections before lookup and never forwards the filename to VirusTotal', async () => {
  const w = await worker();
  await w.save({ ...OFF, enabled: true, hashes: true, hashExtensions: ['pdf'] });
  expect((await w.read()).vt.hashExtensions).toEqual(['pdf']);
  expect(await w.dispatch(hash)).toBe('excluded');
  expect(await w.dispatch({ ...hash, filename: 'private.txt' })).toBe('excluded');
  expect(await w.dispatch({ ...hash, filename: 'private.PDF' })).toBe('missing');
  expect(w.fetch).toHaveBeenCalledTimes(1);
  expect(JSON.stringify(w.fetch.mock.calls)).not.toContain('private');
});

it('keeps a report across worker restarts and clears saved reports on key removal', async () => {
  const w = await worker();
  await w.save({ ...OFF, enabled: true, urls: true, urlMode: 'always' });
  const item: RequestItem = { kind: 'url', index: 0, value: 'https://example.com/news' };
  expect(await w.dispatch(item)).toBe('missing');
  expect(w.storage.vtReports).toBeDefined();
  expect(JSON.stringify(w.storage.vtReports)).not.toMatch(/example|news/);
  const next = await worker();
  Object.assign(next.storage, structuredClone(w.storage));
  expect(await next.dispatch(item, { id: 'INBOX/43' })).toBe('missing');
  expect(next.fetch).not.toHaveBeenCalled();
  expect(await next.dispatch({ ...item, refresh: true })).toBe('missing');
  expect(next.fetch).toHaveBeenCalledTimes(1);
  await next.ask({ type: 'vt/save', forget: true });
  expect(next.storage.vtReports).toBeUndefined();
});

it('asks before cache lookup and scopes decisions to exact host and message across frames and restarts', async () => {
  const w = await worker();
  await w.save({ ...OFF, enabled: true, urls: true });
  expect((await w.read()).vt.urlMode).toBe('ask');
  const item: RequestItem = { kind: 'url', index: 0, value: 'https://example.com/reset?token=synthetic' };
  const scope = { fingerprint: 'a'.repeat(64) };
  expect(await w.dispatch(item, scope)).toBe('ask');
  expect(await w.dispatch({ ...item, refresh: true }, scope)).toBe('ask');
  expect(w.fetch).not.toHaveBeenCalled();
  expect(await w.ask({ type: 'vt/decide', key: w.keys[0], allow: true })).toBe(true);
  const open = { ...mail, url: mail.url + '?_task=mail&_action=preview&_uid=23&_mbox=INBOX' };
  expect(await w.dispatch(item, { ...scope, source: 'open' }, open)).toBe('missing');
  expect(await w.dispatch({ ...item, value: 'https://example.com/other' }, scope)).toBe('missing');
  expect(await w.dispatch({ ...item, value: 'https://sub.example.com/' }, scope)).toBe('ask');
  const other = { ...scope, id: 'INBOX/24' };
  expect(await w.dispatch(item, other)).toBe('ask');
  expect(await w.ask({ type: 'vt/decide', key: w.keys.at(-1), allow: false })).toBe(true);
  const next = await worker();
  Object.assign(next.storage, structuredClone(w.storage));
  expect(await next.dispatch(item, scope)).toBe('missing');
  expect(await next.dispatch(item, other)).toBe('excluded');
  expect(await next.dispatch(item, { fingerprint: 'b'.repeat(64) })).toBe('ask');
  expect(next.fetch).not.toHaveBeenCalled();
  expect(JSON.stringify(next.storage)).not.toMatch(/example.com|synthetic|INBOX/);
  await next.save({ ...OFF, enabled: true });
  expect(await next.dispatch(item, scope)).toBe('excluded');
});
