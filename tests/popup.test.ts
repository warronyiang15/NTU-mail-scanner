// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { bindPreviews } from '../src/popup/preview';
import { summarizeList } from '../src/platforms/list-status';
import { PREVIEW_REQUEST, type PreviewResponse } from '../src/platforms/messages';
import { createBadge, setBadge } from '../src/ui/badge';
import { renderAnalysis, renderVerdict } from '../src/ui/render';
import { analyzeEml, analyzeMailDetailed } from '../src/core/engine';
import { isPrivacySignal } from '../src/core/checks/privacy';
import { parseEml } from '../src/core/parse/mime';
import { buildPreview } from '../src/core/preview';
import { inspectHtml } from '../src/core/parse/html';
import { createMail } from '../src/core/parse/mail';
import { loadFixture, TEST_CONFIG } from './helpers';
import { zipFixture } from './archive-fixture';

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
  expect(reader().querySelector('.html-warning')).toBeNull();
  expect(reader().querySelector('img, a, iframe, style, script, b')).toBeNull();
  document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}));
  expect(reader().hidden).toBe(true);
  expect(document.activeElement).toBe(button);
  expect(reader().textContent).not.toContain('outside.example');
});

it('places the HTML danger banner before routine warnings in the reader and results', async () => {
  const mail = createMail({ html: '<p>Foo</p><div onanimationstart="/* inert-marker */"></div>' });
  const result = analyzeMailDetailed(mail);
  const { title, points, evidence } = result.verdict.signals[0]!;
  const panel = document.createElement('div');
  renderAnalysis(panel, result);

  send.mockResolvedValueOnce({ ok: true, preview: buildPreview(mail, true, result),
    warnings: ['拿不到收信伺服器的 SPF/DKIM/DMARC 結果'], htmlWarning: { title, points, evidence },
  });
  buttons()[0]!.click();
  const content = reader().querySelector('#reader-content')!;
  await vi.waitFor(() => expect(content.firstElementChild?.className).toBe('html-warning'));

  for (const root of [content, panel]) {
    const warning = root.querySelector('[role="alert"].html-warning')!;
    expect(warning.textContent).toContain('危險 · 請勿直接開啟原始郵件');
    expect(warning.textContent).toContain('建議僅使用純文字預覽');
    expect(warning.textContent).toContain('XSS');
    expect(warning.textContent).toContain('+9');
    expect(warning.querySelector('code')?.textContent).toBe('<div> 的 onanimationstart 事件屬性');
    expect(warning.querySelector('code')?.children).toHaveLength(0);
    expect(warning.textContent).toContain('純文字預覽只顯示從郵件擷取出的內文');
    expect(warning.nextElementSibling?.matches('.notice, .warn')).toBe(true);
    expect(root.textContent).not.toContain('inert-marker');
  }
  expect(content.querySelector('.excerpt')?.textContent).toBe('Foo');
});

it('updates a pending OpenAI result in the unread reader without fetching the message again', async () => {
  send.mockResolvedValueOnce({ ...reply('Unread content'), llm: { state: 'pending' } });
  buttons()[0]!.click();
  await vi.waitFor(() => expect(reader().querySelector('.llm')?.textContent).toContain('分析中'));
  send.mockResolvedValueOnce({ state: 'done', score: 7, reasons: ['限時完成信箱驗證'] });
  update(10, list);
  await vi.waitFor(() => expect(reader().querySelector('.llm')?.textContent).toContain('7/10 · 限時完成信箱驗證'));
  expect(send).toHaveBeenCalledTimes(2);
  expect(send).toHaveBeenLastCalledWith(10, { type: 'llm/preview', id: 'first' }, { frameId: 0 });
  expect(reader().textContent).toContain('Unread content');
});

it('shows HTML inspection warnings beside inert filenames in the reader and results', async () => {
  const panel = document.createElement('div');
  const mail = await parseEml(loadFixture('html-attachments/renamed.eml'), TEST_CONFIG);
  const result = analyzeMailDetailed(mail);
  renderAnalysis(panel, result);
  send.mockResolvedValueOnce({ ok: true, preview: buildPreview(mail, false, result), warnings: [] });
  buttons()[0]!.click();
  await vi.waitFor(() => expect(reader().textContent).toContain('handout.txt'));
  for (const root of [reader(), panel.querySelector('.files')!]) {
    expect(root.textContent).toContain('產生及下載檔案');
    expect(root.textContent).not.toMatch(/new Blob|Fixture only|#fixture/);
    expect(root.querySelector('script, a, img, iframe')).toBeNull();
  }
  const unknown = await parseEml(loadFixture('html-attachments/unknown.eml'), TEST_CONFIG);
  renderAnalysis(panel, analyzeMailDetailed(unknown));
  expect(panel.textContent).toContain('掃描不完整');
  expect(panel.querySelector('.files')?.textContent).toContain('文字編碼');
});

it('labels conflicting MIME excerpts as inert text and keeps excerpts out of full results', async () => {
  const mail = await parseEml(loadFixture('mime/destination.eml'), TEST_CONFIG);
  const result = analyzeMailDetailed(mail);
  const panel = document.createElement('div');
  renderAnalysis(panel, result);
  expect(panel.textContent).toContain('純文字 reports.example.test，HTML other.test');
  expect(panel.textContent).not.toMatch(/ref=sample|View report/);
  send.mockResolvedValueOnce({ ok: true, preview: buildPreview(mail, false, result), warnings: [] });
  buttons()[0]!.click();
  await vi.waitFor(() => expect(reader().querySelectorAll('.excerpt')).toHaveLength(2));
  expect(reader().textContent).toContain('純文字版本');
  expect(reader().textContent).toContain('HTML 版本（純文字摘錄）');
  expect(reader().textContent).toContain('View report');
  expect(reader().querySelector('a, img, iframe, script')).toBeNull();
  renderAnalysis(panel, analyzeMailDetailed(await parseEml(loadFixture('mime/incomplete.eml'), TEST_CONFIG)));
  expect(panel.textContent).toContain('無法比較版本');
  expect(panel.textContent).not.toContain('看起來安全');
});

it('shows each mismatch next to the inert filename in both the reader and the full panel', async () => {
  const mail = await parseEml(loadFixture('attachments/signature-mismatch.eml'), TEST_CONFIG);
  mail.attachments[0]!.filename = '<img src=x>.jpg';
  const result = analyzeMailDetailed(mail);
  const panel = document.createElement('div');
  renderAnalysis(panel, result);
  send.mockResolvedValueOnce({ ok: true, preview: buildPreview(mail, false, result), warnings: [] });
  buttons()[0]!.click();
  await vi.waitFor(() => expect(reader().querySelector('li small')).toBeTruthy());
  for (const root of [reader(), panel.querySelector('.files')!]) {
    expect(root.querySelector('img')).toBeNull();
    expect(root.querySelector('li bdi')?.textContent).toBe('<img src=x>.jpg');
    expect(root.querySelector('li small')?.textContent).toMatch(/jpg.*GIF/);
  }
});

it('isolates spoofed filenames and logical suffixes in previews and verdict evidence', async () => {
  const mail = await parseEml(loadFixture('attachments/signature-mismatch.eml'), TEST_CONFIG);
  mail.attachments[0]!.filename = '<img>הערות\u202e.m\u200bsi';
  const result = analyzeMailDetailed(mail);
  const panel = document.createElement('div');
  renderAnalysis(panel, result);
  send.mockResolvedValueOnce({ ok: true, preview: buildPreview(mail, false, result), warnings: [] });
  buttons()[0]!.click();
  await vi.waitFor(() => expect(reader().querySelector('.file-suffix')).toBeTruthy());
  const verdictEvidence = [...panel.querySelectorAll('.ev')].find(node => node.textContent?.includes('[RLO]'))!;
  for (const root of [reader(), panel.querySelector('.files')!, verdictEvidence]) {
    expect(root.querySelector('img, a')).toBeNull();
    expect(root.querySelector('bdi')?.textContent).toBe('<img>הערות[RLO].m[ZWSP]si');
    expect(root.querySelector('.file-suffix > bdi[dir="ltr"]')?.textContent).toBe('.msi');
    expect(root.textContent).not.toMatch(/[\p{Bidi_Control}\u200b]/u);
  }
});

it('isolates member warnings under the correct ZIP without rendering paths, markup or raw controls', async () => {
  const mail = await parseEml(loadFixture('archives/ordinary.eml'), TEST_CONFIG);
  const content = zipFixture([{ name: 'private/<img>\u202e.MsI' }, { name: 'folder/second.pdf.lnk' }]);
  mail.attachments.push({ filename: 'second.zip', mimeType: 'application/zip', content, size: content.length });
  const result = analyzeMailDetailed(mail);
  const panel = document.createElement('div');
  renderAnalysis(panel, result);
  send.mockResolvedValueOnce({ ok: true, preview: buildPreview(mail, false, result), warnings: [] });
  buttons()[0]!.click();
  await vi.waitFor(() => expect(reader().querySelector('.members')).toBeTruthy());
  for (const root of [reader(), panel.querySelector('.files')!]) {
    const archiveLists = root.querySelectorAll('.members');
    expect(archiveLists).toHaveLength(2);
    expect(archiveLists[0]?.textContent).toContain('summary.csv');
    const members = archiveLists[1]!;
    expect(members.parentElement!.querySelector('bdi')?.textContent).toBe('second.zip');
    expect(members.querySelectorAll('li')).toHaveLength(2);
    expect(members.querySelector('bdi')?.textContent).toBe('<img>[RLO].MsI');
    expect(members.querySelector('.file-suffix bdi')?.textContent).toBe('.msi');
    expect(members.textContent).toMatch(/安裝.*方向.*捷徑.*多重副檔名/);
    expect(root.textContent).not.toMatch(/private|folder|\p{Bidi_Control}/u);
    expect(root.querySelector('img, a, script')).toBeNull();
  }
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

it('shows privacy separately in the reader and the full result, including at score zero', async () => {
  const verdict = await analyzeEml(loadFixture('privacy/possible-pixel.eml'));
  expect(verdict.score).toBe(0);
  const root = document.createElement('div');
  renderVerdict(root, verdict);
  const section = root.querySelector('.privacy')!;
  expect(section.textContent).toContain('隱私');
  expect(section.textContent).toContain('外部資源 2 個');
  expect(section.textContent).toContain('疑似追蹤像素 1 個');
  expect(section.textContent).toContain('pixel.example');
  expect(section.textContent).toContain('無法確認資源是否已載入');
  expect(root.querySelectorAll('.warn')).toHaveLength(1);
  expect(root.querySelector('.warn')?.textContent).toContain('沒有留下 SPF / DKIM / DMARC 驗證結果');
  expect(root.querySelector('.pts')).toBeNull();
  expect(root.querySelector('img, a, iframe, style, script')).toBeNull();

  const status = summarizeList([{
    previewId: 'mail', subject: 'Newsletter', state: {kind: 'done', partial: false, verdict},
  }], true, 'INBOX');
  update(10, status);
  expect(buttons()[0]!.textContent).toContain('疑似追蹤像素');
  send.mockResolvedValue({ ...reply('Newsletter'), privacy: verdict.signals.filter(isPrivacySignal) });
  buttons()[0]!.click();
  await vi.waitFor(() => expect(reader().querySelector('.privacy')?.textContent).toBe(section.textContent));
  expect(reader().textContent).not.toMatch(/synthetic-only|open\.gif/);
  expect(reader().querySelector('img, a, iframe, style, script')).toBeNull();
});

it('marks individual resources sharing a host and promotes a repeated hidden source', async () => {
  const { privacy } = inspectHtml(`
    <img src="//same.example/logo" width="100" height="50">
    <img src="//same.example/secret?id=private" width="2" height="2">
    <img src="//same.example/repeated">
    <div hidden><img src="//same.example/repeated"></div>`);
  send.mockResolvedValue({ ...reply('Newsletter'), privacy: [{ title: '外部資源 3 個' }], resources: privacy.resources });
  buttons()[0]!.click();
  await vi.waitFor(() => expect(reader().querySelectorAll('.resources li')).toHaveLength(3));
  const rows = [...reader().querySelectorAll('.resources li')];
  expect(rows[0]!.textContent).toContain('#2 圖片疑似追蹤像素same.example · 2 × 2 px');
  expect(rows[1]!.textContent).toContain('#3 圖片疑似追蹤像素same.example · 已隱藏');
  expect(rows[2]!.textContent).toContain('#1 圖片same.example · 100 × 50 px');
  expect(rows[2]!.classList.contains('suspected')).toBe(false);
  expect(reader().querySelectorAll('.suspected')).toHaveLength(2);
  expect(reader().querySelector('img, a, iframe, style, script')).toBeNull();
  expect(reader().textContent).not.toMatch(/secret|private|repeated/);
  back().click();
  expect(reader().querySelector('.resources')).toBeNull();
});

it('preserves privacy in a crowded tooltip, then clears it on badge reuse', async () => {
  const badge = createBadge();
  const verdict = await analyzeEml(loadFixture('privacy/possible-pixel.eml'));
  const reasons = [1, 2, 3, 4].map(n => ({
    id: 'sender.' + n, category: 'sender' as const, points: 2, title: 'Reason ' + n,
  }));
  setBadge(badge, {kind: 'done', partial: false, verdict: {
    ...verdict, score: 8, level: 'danger', signals: [...reasons, ...verdict.signals],
  }});
  expect(badge.title).toContain('Reason 3');
  expect(badge.title).not.toContain('Reason 4');
  expect(badge.title.match(/沒有留下 SPF \/ DKIM \/ DMARC 驗證結果/g)).toHaveLength(1);
  expect(badge.title.match(/疑似追蹤像素/g)).toHaveLength(1);
  expect(badge.shadowRoot?.textContent).toContain('隱私');
  setBadge(badge, {kind:'pending'});
  expect(badge.title).not.toContain('隱私');
  expect(badge.shadowRoot?.textContent).not.toContain('隱私');
});

it('reloads the selected report without fetching mail and polls pending results without restarting work', async () => {
  const item = { mode: 'upload', index: 0, label: 'example.txt', state: 'skipped', reason: 'processing' };
  send.mockResolvedValueOnce({ ...reply('Example'), reports: [item] });
  buttons()[0]!.click();
  const reports = () => reader().querySelector('.reputation')!;
  const refresh = () => reports().querySelector('button')!;
  await vi.waitFor(() => expect(reports()?.textContent).toContain('仍在分析中'));
  send.mockResolvedValueOnce([{ ...item, state: 'pending', reason: undefined }]);
  refresh().click();
  refresh().click();
  expect(send).toHaveBeenCalledTimes(2);
  expect(send).toHaveBeenLastCalledWith(10, { type: 'vt/refresh', id: 'first' }, { frameId: 0 });
  await vi.waitFor(() => expect(reports().querySelector('.vt-spinner')).not.toBeNull());
  expect(refresh().disabled).toBe(false);
  expect(reports().textContent).toContain('已更新進度，仍在等待報告');
  send.mockResolvedValueOnce([{ ...item, state: 'clear', reason: undefined, total: 73, assessed: 60, malicious: 0, suspicious: 0 }]);
  update(10, list);
  expect(send).toHaveBeenLastCalledWith(10, { type: 'vt/preview', id: 'first' }, { frameId: 0 });
  await vi.waitFor(() => expect(reports().textContent).toContain('60/73 個引擎完成評估'));
  expect(reports().querySelector('.vt-spinner')).toBeNull();
  expect(refresh().disabled).toBe(false);
  expect(reader().textContent).toContain('Example');
});

it('keeps the refresh control available across polling and honors clicks during a pending read', async () => {
  const pending = { mode: 'upload', index: 0, label: 'report.txt', state: 'pending' };
  send.mockResolvedValueOnce({ ...reply('Example'), reports: [pending] });
  buttons()[0]!.click();
  await vi.waitFor(() => expect(reader().querySelector('.vt-spinner')).not.toBeNull());
  const button = reader().querySelector<HTMLButtonElement>('.reputation button')!;
  expect(button.disabled).toBe(false);
  let resolve!: (items: unknown[]) => void;
  send.mockReturnValueOnce(new Promise(done => { resolve = done; }));
  update(10, list);
  button.click();
  button.click();
  expect(button.textContent).toContain('正在更新');
  const date = 1704067200;
  const checkedAt = date + 3600;
  send.mockResolvedValueOnce([{ ...pending, state: 'clear', date, checkedAt }]);
  resolve([pending]);
  await vi.waitFor(() => expect(reader().querySelectorAll('.reputation time')).toHaveLength(2));
  expect(send).toHaveBeenCalledTimes(3);
  expect(send).toHaveBeenLastCalledWith(10, { type: 'vt/refresh', id: 'first' }, { frameId: 0 });
  expect(reader().querySelector('.reputation button')).toBe(button);
  const [checked, analysis] = reader().querySelectorAll('time');
  expect(checked!.textContent).toContain('查詢完成');
  expect(analysis!.textContent).toContain('報告分析');
  const format = new Intl.DateTimeFormat(undefined, {
    year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
    second: '2-digit', timeZoneName: 'shortOffset',
  });
  expect(checked!.textContent).toContain(format.format(checkedAt * 1000));
  expect(analysis!.textContent).toContain(format.format(date * 1000));
});
