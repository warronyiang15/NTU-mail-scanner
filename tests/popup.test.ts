// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { bindPreviews } from '../src/popup/preview';
import { summarizeList } from '../src/platforms/list-status';
import { PREVIEW_REQUEST, type PreviewResponse } from '../src/platforms/messages';
import { createBadge, setBadge } from '../src/ui/badge';

const send = vi.fn();
const query = vi.fn();
const reply = (text: string): PreviewResponse => ({
  ok: true, preview: { text, partial: true, truncated: true, alternateText: 'alternate', hosts: ['outside.example'],
    filenames: ['<img>'] }, warnings: ['<b>warning</b>'],
});
const list = summarizeList([], true, 'INBOX');
list.previews = ['first', 'second'].map(id => ({ id, subject: 'Same subject', level: 'safe', partial: true }));
const buttons = () => [...document.querySelectorAll<HTMLButtonElement>('#preview-list button')];
const reader = () => document.querySelector<HTMLElement>('#reader')!;
const back = () => document.querySelector<HTMLButtonElement>('#reader-back')!;
let update: ReturnType<typeof bindPreviews>;

beforeEach(() => {
  const html = readFileSync(import.meta.dirname + '/../src/popup/popup.html', 'utf8');
  document.body.replaceChildren(...new DOMParser().parseFromString(html, 'text/html').body.children);
  vi.stubGlobal('chrome', { tabs: { sendMessage: send, query } });
  query.mockResolvedValue([{ id: 10 }]);
  update = bindPreviews();
  update(10, list);
});

afterEach(() => {
  back().click();
  vi.unstubAllGlobals();
  vi.resetAllMocks();
});

it('only fetches on request, renders literal data and restores focus after two polls', async () => {
  expect(send).not.toHaveBeenCalled();
  send.mockResolvedValue(reply('<img src="https://example.org">'));
  const button = buttons()[1]!;
  button.click();
  expect(send).toHaveBeenCalledWith(10, {type: PREVIEW_REQUEST, id: 'second'}, {frameId: 0});
  await vi.waitFor(() => expect(reader().textContent).toContain('alternate'));
  update(10, list);
  update(10, list);
  expect(send).toHaveBeenCalledTimes(1);
  expect(document.activeElement).toBe(back());
  expect(reader().textContent).toContain('內容不完整');
  expect(reader().textContent).toContain('省略');
  expect(reader().textContent).toContain('outside.example');
  expect(reader().textContent).toContain('<img');
  expect(reader().querySelector('img, a, iframe, style, script, b')).toBeNull();
  document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}));
  expect(reader().hidden).toBe(true);
  expect(document.activeElement).toBe(button);
  expect(reader().textContent).not.toContain('outside.example');
});

it('discards a delayed response after close, reselection or tab change', async () => {
  let finish!: (res: PreviewResponse) => void;
  send.mockReturnValueOnce(new Promise<PreviewResponse>(resolve => { finish = resolve; }));
  buttons()[0]!.click();
  back().click();
  send.mockResolvedValueOnce(reply('current'));
  buttons()[1]!.click();
  await vi.waitFor(() => expect(reader().textContent).toContain('current'));
  finish(reply('previous'));
  await Promise.resolve();
  expect(reader().textContent).not.toContain('previous');
  update(11, list);
  expect(reader().hidden).toBe(true);
  expect(reader().textContent).not.toContain('current');
});

it('clears stale selections and hides controls on disable', async () => {
  send.mockResolvedValue({ok: false, error: 'stale'});
  buttons()[0]!.click();
  await vi.waitFor(() => expect(reader().textContent).toContain('狀態已變更'));
  update(10, { ...list, previews: list.previews.slice(1) });
  expect(reader().hidden).toBe(true);
  update(10, { ...list, enabled: false });
  expect(buttons()).toHaveLength(0);
});

it('keeps a capped low-score badge distinct from an all-clear result', () => {
  const badge = createBadge();
  setBadge(badge, {kind:'done', partial: true, verdict:{score:0, level:'safe', signals:[], authChecked:false}});
  expect(badge.shadowRoot?.querySelector('.b')?.textContent).toBe('0*');
  expect(badge.title).not.toContain('安全');
});
