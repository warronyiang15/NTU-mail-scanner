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
  const labels = [...get('types').querySelectorAll('label')];
  expect(labels).toHaveLength(ATTACHMENT_EXTENSION_CATALOG.length);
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
  get('authority').click();
  get('clear').click();
  expect(get('authority').checked).toBe(false);
  labels.find(label => label.textContent === '.lnk')!.click();
  get('authority').click();
  get('save').click();
  await vi.waitFor(() => expect(get('feedback').textContent).toContain('未取得網站權限'));
  expect(request).toHaveBeenCalledWith({ origins: [ORIGIN] });
  expect(sendMessage).not.toHaveBeenCalled();
  request.mockResolvedValue(true);
  get('save').click();
  await vi.waitFor(() => expect(sendMessage).toHaveBeenCalledWith(expect.objectContaining({
    type: 'vt/save', options: { ...OFF, enabled: true, uploads: true, extensions: ['lnk'] },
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
