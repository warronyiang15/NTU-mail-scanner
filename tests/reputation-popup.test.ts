// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { afterEach, expect, it, vi } from 'vitest';
import { bindReputation } from '../src/popup/reputation';
import { ATTACHMENT_EXTENSION_CATALOG } from '../src/core/util/attachment-catalog';
import { DEFAULT_SETTINGS } from '../src/platforms/settings';
import { OFF, ORIGIN } from '../src/reputation/types';
import { showReports } from '../src/ui/reputation';

afterEach(() => vi.unstubAllGlobals());

it('presents the exact searchable selection, requires consent and handles denied permission', async () => {
  const html = readFileSync(import.meta.dirname + '/../src/popup/popup.html', 'utf8');
  document.body.replaceChildren(...new DOMParser().parseFromString(html, 'text/html').body.children);
  const sendMessage = vi.fn(async () => true);
  const request = vi.fn(async () => false);
  vi.stubGlobal('chrome', { runtime: { sendMessage }, permissions: { request } });
  const update = bindReputation(vi.fn());
  const get = (id: string) => document.querySelector<HTMLInputElement>('#vt-' + id)!;
  update(DEFAULT_SETTINGS);
  expect(get('enabled').checked).toBe(false);
  expect(get('selection').hidden).toBe(true);
  expect(get('hourly-limit').value).toBe('20');
  const labels = [...get('types').querySelectorAll('label')];
  expect(labels).toHaveLength(ATTACHMENT_EXTENSION_CATALOG.filter(ext => !['disk-image', 'system'].includes(ext.group)).length);
  expect(get('types').textContent).not.toMatch(/磁碟映像|可觸發系統操作|\.iso|\.reg/);
  expect(get('authority')).toBeNull();
  get('enabled').click();
  get('uploads').click();
  get('save').click();
  expect(request).not.toHaveBeenCalled();
  get('search').value = '.lnk';
  get('search').dispatchEvent(new Event('input'));
  expect(labels.filter(label => !label.style.display).map(label => label.textContent)).toEqual(['.lnk']);
  labels.find(label => label.textContent === '.lnk')!.click();
  expect(get('selected').textContent).toContain('.lnk');
  expect(get('selected').textContent).not.toContain('.msi');
  get('clear').click();
  expect(get('selected').textContent).toContain('未選取');
  labels.find(label => label.textContent === '.lnk')!.click();
  get('save').click();
  await vi.waitFor(() => expect(get('feedback').textContent).toContain('未取得網站權限'));
  expect(request).toHaveBeenCalledWith({ origins: [ORIGIN] });
  expect(sendMessage).not.toHaveBeenCalled();
  request.mockResolvedValue(true);
  get('hourly-limit').value = '0';
  get('save').click();
  expect(get('feedback').textContent).toContain('每小時查詢上限');
  expect(sendMessage).not.toHaveBeenCalled();
  get('hourly-limit').value = '8';
  get('save').click();
  await vi.waitFor(() => expect(sendMessage).toHaveBeenCalledWith(expect.objectContaining({
    type: 'vt/save', options: { ...OFF, enabled: true, uploads: true, extensions: ['lnk'], hourlyLimit: 8 },
  })));
});

it('keeps the local score while highlighting stale detections and literal item names', () => {
  const parent = document.createElement('div');
  parent.innerHTML = '<div class="head"><span>0/10</span><span>看起來安全</span></div>';
  showReports(parent, [
    { mode: 'hash', state: 'missing', index: 0, label: 'notes.txt' },
    { mode: 'upload', state: 'stale', index: 1, label: '<img>.pdf', malicious: 2, suspicious: 0, total: 20, date: 1234567890 },
  ]);
  expect(parent.textContent).toContain('0/10');
  expect(parent.textContent).not.toContain('看起來安全');
  expect(parent.querySelector('.reputation div')?.textContent).toContain('⚠ 附件上傳 #2 <img>.pdf');
  expect(parent.textContent).toContain('惡意 2');
  expect(parent.textContent).toContain('報告已過期');
  expect(parent.querySelector('img')).toBeNull();
});

it('shows a local hourly reset when a VirusTotal item was skipped', () => {
  const parent = document.createElement('div');
  const resetAt = Date.UTC(2025, 11, 21, 13) / 1000;
  const time = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' }).format(resetAt * 1000);
  showReports(parent, [{ mode: 'hash', state: 'skipped', reason: 'hourly-limit', resetAt, index: 0, label: 'notes.txt' }]);
  expect(parent.textContent).toContain('已達每小時查詢上限');
  expect(parent.textContent).toContain(time);
  expect(parent.textContent).not.toContain('查詢配額不足');
});

it('migrates URL checks to ask and saves always and never modes', async () => {
  const html = readFileSync(import.meta.dirname + '/../src/popup/popup.html', 'utf8');
  document.body.replaceChildren(...new DOMParser().parseFromString(html, 'text/html').body.children);
  const sendMessage = vi.fn(async () => true);
  vi.stubGlobal('chrome', { runtime: { sendMessage }, permissions: { request: async () => true } });
  const update = bindReputation(vi.fn());
  const get = (id: string) => document.querySelector<HTMLInputElement>('#vt-' + id)!;
  const vt = { ...OFF, enabled: true, urls: true, ready: true, revision: '1' };
  update({ ...DEFAULT_SETTINGS, vt });
  expect(get('ask').checked).toBe(true);
  get('always').click();
  get('save').click();
  await vi.waitFor(() => expect(sendMessage).toHaveBeenCalledWith(expect.objectContaining({
    type: 'vt/save', options: { ...OFF, enabled: true, urls: true, urlMode: 'always' },
  })));
  update({ ...DEFAULT_SETTINGS, vt: { ...vt, urlMode: 'always' } });
  expect(get('always').checked).toBe(true);
  get('never').click();
  get('save').click();
  await vi.waitFor(() => expect(sendMessage).toHaveBeenCalledWith(expect.objectContaining({
    type: 'vt/save', options: { ...OFF, enabled: true, urls: false },
  })));
});

it('edits separate hash and upload sets in one searchable picker and restores them', async () => {
  const html = readFileSync(import.meta.dirname + '/../src/popup/popup.html', 'utf8');
  document.body.replaceChildren(...new DOMParser().parseFromString(html, 'text/html').body.children);
  const sendMessage = vi.fn(async () => true);
  vi.stubGlobal('chrome', { runtime: { sendMessage }, permissions: { request: async () => true } });
  const update = bindReputation(vi.fn());
  const get = (id: string) => document.querySelector<HTMLInputElement>('#vt-' + id)!;
  const label = (ext: string) => [...get('types').querySelectorAll('label')].find(el => el.textContent === '.' + ext)!;
  const vt = { ...OFF, enabled: true, hashes: true, ready: true, revision: '1' };
  update({ ...DEFAULT_SETTINGS, vt });
  expect(get('all').checked).toBe(true);
  expect(get('picker').hidden).toBe(true);
  get('all').click();
  get('save').click();
  expect(get('feedback').textContent).toContain('請選取要查詢雜湊');
  expect(sendMessage).not.toHaveBeenCalled();
  label('pdf').click();
  get('uploads').click();
  expect(get('edit-upload').getAttribute('aria-pressed')).toBe('true');
  expect(label('pdf').querySelector('input')!.checked).toBe(false);
  label('txt').click();
  get('edit-hash').click();
  expect(label('pdf').querySelector('input')!.checked).toBe(true);
  expect(label('txt').querySelector('input')!.checked).toBe(false);
  get('search').value = 'not-an-extension';
  get('search').dispatchEvent(new Event('input'));
  expect(get('empty').hidden).toBe(false);
  get('save').click();
  const options = { ...OFF, enabled: true, hashes: true, uploads: true, hashExtensions: ['pdf'], extensions: ['txt'] };
  await vi.waitFor(() => expect(sendMessage).toHaveBeenCalledWith(expect.objectContaining({ type: 'vt/save', options })));
  update({ ...DEFAULT_SETTINGS, vt: { ...vt, ...options } });
  expect(get('all').checked).toBe(false);
  expect(get('empty').hidden).toBe(true);
  get('clear').click();
  expect(get('edit-hash').textContent).toContain('0');
  get('edit-upload').click();
  expect(label('txt').querySelector('input')!.checked).toBe(true);
});

it('groups pending decisions by hostname, keeps controls stable and hides opaque decision keys', () => {
  const parent = document.createElement('div');
  const items = ['news.example', 'news.example', 'sub.news.example'].map((label, index) => ({
    label, index, state: 'ask' as const, mode: 'url' as const, choiceKey: 'secret-' + label,
  }));
  showReports(parent, items, vi.fn());
  const card = parent.querySelector('aside')!;
  expect(card.textContent).toContain('news.example × 2');
  expect(card.querySelectorAll('button')).toHaveLength(4);
  expect(parent.innerHTML).not.toContain('secret-');
  expect(parent.querySelector('header button')).toBeNull();
  showReports(parent, items, vi.fn());
  expect(parent.querySelector('aside')).toBe(card);
  showReports(parent, [{ index: 0, mode: 'url', state: 'excluded', label: 'news.example' }]);
  expect(parent.querySelector('aside')).toBeNull();
});
