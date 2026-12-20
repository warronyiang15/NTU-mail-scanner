import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { PREVIEW_REQUEST, STATUS_REQUEST, type PreviewResponse } from '../src/platforms/messages';

type Listener = Parameters<typeof chrome.runtime.onMessage.addListener>[0];

const { listScanner, createListScanner } = vi.hoisted(() => {
  const listScanner = { status: vi.fn(() => null), preview: vi.fn(), reports: vi.fn(), setEnabled: vi.fn() };
  return { listScanner, createListScanner: vi.fn((): typeof listScanner | null => listScanner) };
});
vi.mock('../src/platforms/ntu-webmail/list-scanner', () => ({ createListScanner }));
vi.mock('../src/platforms/runner', () => ({ startScanner: () => ({ setEnabled: vi.fn() }) }));
vi.mock('../src/platforms/settings', () => ({
  loadSettings: async () => ({ listScan: true, openScan: false, linkScan: true, attachmentScan: true }),
  onSettingsChanged: vi.fn(),
}));

const addListener = vi.fn<(listener: Listener) => void>();
const sender = { id: 'own-extension' };

beforeEach(() => {
  vi.resetModules();
  vi.clearAllMocks();
  vi.stubGlobal('chrome', { runtime: { id: sender.id, getURL: (path: string) => 'chrome-extension://own-extension/' + path, onMessage: { addListener } } });
});

afterEach(() => vi.unstubAllGlobals());

async function start(): Promise<Listener> {
  await import('../src/platforms/ntu-webmail/content');
  return addListener.mock.calls[0]![0];
}

it('answers status polling synchronously without requesting a preview', async () => {
  const listener = await start();
  const respond = vi.fn();
  for (let i = 0; i < 3; i++) {
    expect(listener({ type: STATUS_REQUEST }, sender, respond)).toBeUndefined();
  }
  expect(respond).toHaveBeenCalledTimes(3);
  expect(respond).toHaveBeenCalledWith({ platform: 'ntu-webmail', list: null });
  expect(listScanner.preview).not.toHaveBeenCalled();
});

it('skips untrusted senders and preview requests that supply routing or malformed IDs', async () => {
  const listener = await start();
  const respond = vi.fn();
  listener({ type: PREVIEW_REQUEST, id: 'valid-id' }, { id: 'other-extension' }, respond);
  listener({ type: STATUS_REQUEST }, {}, respond);
  for (const request of [
    { type: PREVIEW_REQUEST, id: 12 },
    { type: PREVIEW_REQUEST, id: '' },
    { type: PREVIEW_REQUEST, id: 'https://other.test/' },
    { type: PREVIEW_REQUEST, id: 'valid-id', mailbox: 'INBOX', uid: '12' },
    { type: PREVIEW_REQUEST, id: 'valid-id', url: 'https://other.test/' },
    null,
  ]) {
    expect(listener(request, sender, respond)).toBeUndefined();
  }
  expect(respond).not.toHaveBeenCalled();
  expect(listScanner.preview).not.toHaveBeenCalled();
});

it('keeps the message channel open and responds once after a preview resolves or rejects', async () => {
  const listener = await start();
  const respond = vi.fn();
  let finish!: (response: PreviewResponse) => void;
  listScanner.preview.mockReturnValueOnce(new Promise<PreviewResponse>((resolve) => { finish = resolve; }));
  expect(listener({ type: PREVIEW_REQUEST, id: 'current-id' }, sender, respond)).toBe(true);
  expect(listScanner.preview).toHaveBeenCalledWith('current-id');
  expect(respond).not.toHaveBeenCalled();
  finish({ ok: false, error: 'stale' });
  await Promise.resolve();
  expect(respond).toHaveBeenCalledExactlyOnceWith({ ok: false, error: 'stale' });

  respond.mockClear();
  listScanner.preview.mockRejectedValueOnce(new Error('SYNTHETIC-SENSITIVE'));
  expect(listener({ type: PREVIEW_REQUEST, id: 'current-id' }, sender, respond)).toBe(true);
  await Promise.resolve();
  expect(respond).toHaveBeenCalledExactlyOnceWith({ ok: false, error: 'failed' });
});

it('does not register the receiver when the content script has no top-frame list scanner', async () => {
  createListScanner.mockReturnValueOnce(null);
  await import('../src/platforms/ntu-webmail/content');
  expect(addListener).not.toHaveBeenCalled();
});

it('only allows the extension popup to restart the selected report', async () => {
  const listener = await start();
  const respond = vi.fn();
  const id = 'abcd1234-1234-1234-1234-123456789abc';
  const message = { type: 'vt/refresh', id };
  listener(message, { ...sender, url: 'https://wmail1.cc.ntu.edu.tw/rc/' }, respond);
  expect(listScanner.reports).not.toHaveBeenCalled();
  listener(message, { ...sender, url: chrome.runtime.getURL('popup/popup.html') }, respond);
  expect(listScanner.reports).toHaveBeenCalledExactlyOnceWith(id, true);
  listener({ type: 'vt/preview', id }, sender, respond);
  expect(listScanner.reports).toHaveBeenLastCalledWith(id, false);
});
