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
  const storageChanged = vi.fn();
  const connect = vi.fn();
  const receive = vi.fn();
  const restrict = vi.fn(async () => {});
  const area = {
    setAccessLevel: restrict,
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
        postMessage(msg: { check?: string; report?: { state: string } }) {
          if (msg.report) return resolve(msg.report.state);
          if (msg.check && recheck) onMessage.mock.calls[0]![0]({ check: msg.check });
          else { onDisconnect.mock.calls[0]![0](); disconnect(); }
        },
      });
      onMessage.mock.calls[0]?.[0]({ item: { ...item }, scope });
    });
  }
  return { storage, restrict, fetch, notify, contains, save, read, ask, dispatch };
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
  await w.save({ ...OFF, enabled: true, urls: true });
  expect(await w.dispatch({ kind: 'url', index: 0, value: 'https://example.com/reset?token=abc' })).toBe('excluded');
  expect(await w.dispatch({ kind: 'url', index: 0, value: 'https://example.com/news' })).toBe('missing');
  expect(w.fetch).toHaveBeenCalledTimes(1);
  expect(JSON.stringify(w.storage.vtQuota)).not.toMatch(/news|example|token|reset/);
});
