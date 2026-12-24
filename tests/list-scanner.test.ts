// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://wmail1.cc.ntu.edu.tw/rc/?_task=mail"}
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createListScanner, type ListScanner } from '../src/platforms/ntu-webmail/list-scanner';
import { analyzeEml } from '../src/core/engine';
import { loadFixture } from './helpers';
import { DEFAULT_POLICY } from '../src/core/config';
import { LLM_OPTIONS } from '../src/llm/types';

const BADGE = '[data-ntu-mail-scanner-badge]';
const MISSING_AUTH_WARNING = '信從校外寄來，但臺大收信伺服器沒有留下 SPF / DKIM / DMARC 驗證結果';
const token = 'synthetic-token';
const rowId = (uid: string) => 'rcmrow' + btoa(uid).replace(/=+$/, '');

function row(uid: string, subject: string, className = 'message unread'): HTMLTableRowElement {
  const result = document.createElement('tr');
  result.id = rowId(uid);
  result.className = className;
  const cell = result.insertCell();
  cell.className = 'subject';
  cell.textContent = subject;
  return result;
}

function mail(subject: string, body: string, contentType = 'text/plain'): Response {
  const source = [
    'From: Student <student@example.test>',
    'To: Recipient <recipient@example.test>',
    `Subject: ${subject}`,
    `Content-Type: ${contentType}; charset=utf-8`,
    '',
    body,
    '',
  ].join('\r\n');
  return new Response(source, { headers: { 'Content-Type': 'message/rfc822' } });
}

function deferredResponse() {
  let finish!: (result: Response) => void;
  const promise = new Promise<Response>((resolve) => { finish = resolve; });
  return { promise, finish };
}

let scanner: ListScanner;
const fetchMock = vi.fn<typeof fetch>();
const tbody = () => document.querySelector('tbody')!;
const ids = () => scanner.status()!.previews.map(({ id }) => id);
const folder = () => document.querySelector('#mailboxlist li.selected a')!;
const requested = () => fetchMock.mock.calls.map(([url]) => new URL(String(url)));

beforeEach(() => {
  history.replaceState({}, '', '?_task=mail');
  document.body.innerHTML = `
    <input type="hidden" name="_token" value="${token}">
    <ul id="mailboxlist"><li class="selected"><a rel="INBOX">Inbox <span class="unreadcount">2</span></a></li></ul>
    <table id="messagelist"><tbody></tbody></table>`;
  fetchMock.mockReset().mockImplementation(async (input) => {
    const uid = new URL(String(input)).searchParams.get('_uid');
    return mail('Shared subject', `Message ${uid}`);
  });
  vi.stubGlobal('fetch', fetchMock);
  scanner = createListScanner()!;
});

afterEach(() => {
  scanner.setEnabled(false);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('unread pre-scan', () => {
  it.each([
    ['<script type="text/plain">inert-marker</script>', 6, '<script>'],
    ['<div onanimationstart="/* inert-marker */"></div>', 9, '<div> 的 onanimationstart 事件屬性'],
  ])('returns the triggering markup as text without any attribute values', async (markup, points, evidence) => {
    fetchMock.mockImplementation(async () => mail('Shared subject', '<p>Meeting notes</p>' + markup, 'text/html'));
    const entry = row('1', 'Shared subject');
    tbody().append(entry);
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()?.top[0]?.score).toBe(points));

    const response = await scanner.preview(ids()[0]!);
    expect(response).toMatchObject({
      ok: true, preview: { text: 'Meeting notes' }, warnings: [MISSING_AUTH_WARNING],
      htmlWarning: { points, evidence },
    });
    expect(JSON.stringify(response)).not.toContain('inert-marker');
    expect(entry.classList.contains('unread')).toBe(true);
  });

  it('checks only unread rows with OpenAI after explicit unread consent and exposes the result in preview', async () => {
    const sendMessage = vi.fn(async () => ({ state: 'done', score: 7, reasons: ['限時完成信箱驗證'] }));
    vi.stubGlobal('chrome', { runtime: { sendMessage } });
    const unread = row('1', 'Shared subject');
    const read = row('2', 'Shared subject', 'message');
    tbody().append(unread, read);
    const llm = { ...LLM_OPTIONS, enabled: true, body: true, configured: true, ready: true, revision: 'initial' };
    scanner.setEnabled(true, { ...DEFAULT_POLICY, llm });
    await vi.waitFor(() => expect(scanner.status()?.scanned).toBe(1));
    expect(sendMessage).not.toHaveBeenCalled();

    const policy = { ...DEFAULT_POLICY, llm: { ...llm, unread: true, revision: 'unread' } };
    scanner.setEnabled(false, policy);
    expect(unread.querySelector(BADGE)).toBeNull();
    expect(sendMessage).not.toHaveBeenCalled();
    scanner.setEnabled(true, policy);
    await vi.waitFor(() => expect(unread.querySelector(BADGE)?.getAttribute('title')).toContain('OpenAI 檢查：7/10'));
    expect(sendMessage).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ type: 'llm/score', source: 'list',
      id: 'INBOX/1', evidence: { subject: 'Shared subject', body: 'Message 1' } }));
    expect(read.querySelector(BADGE)).toBeNull();
    expect(unread.classList.contains('unread')).toBe(true);
    expect(await scanner.preview(ids()[0]!)).toMatchObject({ ok: true, llm: { state: 'done', score: 7 } });
  });

  it('reports HTML indicators on the correct unread attachment without exposing or loading its contents', async () => {
    const source = loadFixture('html-attachments/indicators.eml');
    fetchMock.mockImplementation(async () => new Response(new Uint8Array(source)));
    const entry = row('1', 'HTML attachment indicators');
    tbody().append(entry);
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()?.top[0]?.score).toBe(6));
    expect(entry.querySelector<HTMLElement>(BADGE)?.title).toContain('產生及下載檔案');
    const response = await scanner.preview(ids()[0]!);
    expect(response).toMatchObject({
      ok: true, warnings: [MISSING_AUTH_WARNING], preview: {
        filenames: ['example.html'], hosts: [], partial: false,
        attachmentNotes: [expect.arrayContaining([expect.stringContaining('產生及下載檔案')])],
      },
    });
    expect(JSON.stringify([response, scanner.status()])).not.toMatch(/new Blob|Fixture only|#fixture|<script/);
    expect(entry.classList.contains('unread')).toBe(true);
    expect(requested().map(url => url.searchParams.get('_action'))).toEqual(['viewsource', 'viewsource']);
  });

  it('refreshes badges and expires old previews when either rule category changes', async () => {
    const source = new TextDecoder().decode(loadFixture('attachments/multiple-suffix.eml'));
    fetchMock.mockImplementation(async () => new Response(source, { headers: { 'Content-Type': 'message/rfc822' } }));
    tbody().append(row('1', 'Attachment checks'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()?.top[0]?.score).toBe(8));
    const id = ids()[0]!;
    const initial = await scanner.preview(id);
    expect(initial).toMatchObject({ ok: true, preview: {
      filenames: ['report.pdf.final.lnk', 'notes.txt'], hosts: ['example.test'],
      attachmentNotes: [expect.arrayContaining(['多重副檔名可能掩飾檔案類型']), []],
    } });
    expect(JSON.stringify(initial)).not.toContain('INERT-');
    expect(initial).toMatchObject({ warnings: [MISSING_AUTH_WARNING, '連結使用未加密的 HTTP'] });
    scanner.setEnabled(true, { attachmentScan: false, linkScan: true });
    expect(await scanner.preview(id)).toEqual({ ok: false, error: 'stale' });
    await vi.waitFor(() => expect(scanner.status()?.levels.safe).toBe(1));
    expect(tbody().querySelector(BADGE)?.getAttribute('title')).toContain('附件掃描已關閉');
    const linksOnly = await scanner.preview(ids()[0]!);
    expect(linksOnly).toMatchObject({ ok: true, preview: {
      disabled: ['attachment'], hosts: ['example.test'], filenames: ['report.pdf.final.lnk', 'notes.txt'],
    } });
    expect(JSON.stringify(linksOnly)).not.toContain('attachmentNotes');
    scanner.setEnabled(true, { attachmentScan: true, linkScan: false });
    await vi.waitFor(() => expect(scanner.status()?.top[0]?.score).toBe(8));
    const filesOnly = await scanner.preview(ids()[0]!);
    expect(filesOnly).toMatchObject({ ok: true, preview: { disabled: ['link'], hosts: [] } });
    expect(JSON.stringify(filesOnly)).not.toContain('未加密的 HTTP');
  });

  it('distinguishes an ordinary ZIP directory from a verdict about the contents', async () => {
    const source = new TextDecoder().decode(loadFixture('attachments/ordinary-zip.eml'));
    fetchMock.mockImplementation(async () => new Response(source, { headers: { 'Content-Type': 'message/rfc822' } }));
    tbody().append(row('1', 'Ordinary ZIP'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()?.scanned).toBe(1));
    const title = tbody().querySelector(BADGE)?.getAttribute('title');
    expect(title).toContain('0/10 風險分數低');
    expect(title).toContain('僅檢查壓縮檔目錄，未檢查檔案內容');
    expect(await scanner.preview(ids()[0]!)).toMatchObject({ ok: true, preview: {
      filenames: ['archive.zip'], attachmentNotes: [['僅檢查壓縮檔目錄，未檢查檔案內容']],
    } });
  });

  it('keeps ZIP findings in the preview only while attachment scanning is enabled', async () => {
    const source = new TextDecoder().decode(loadFixture('archives/later-shortcut.eml'));
    fetchMock.mockImplementation(async () => new Response(source, { headers: { 'Content-Type': 'message/rfc822' } }));
    tbody().append(row('1', 'Later shortcut'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()?.top[0]?.score).toBe(8));
    expect(tbody().querySelector(BADGE)?.getAttribute('title')).toContain('捷徑');
    expect(JSON.stringify(scanner.status())).not.toContain('report.pdf');
    const id = ids()[0]!;
    const response = await scanner.preview(id);
    expect(response).toMatchObject({ ok: true, warnings: [MISSING_AUTH_WARNING], preview: {
      partial: false, filenames: ['package.zip'], archiveEntries: [[{ name: 'readme.txt' }, { name: 'report.pdf.v2.LnK' }]],
    } });
    scanner.setEnabled(true, { linkScan: true, attachmentScan: false });
    expect(await scanner.preview(id)).toEqual({ ok: false, error: 'stale' });
    await vi.waitFor(() => expect(scanner.status()?.levels.safe).toBe(1));
    expect(JSON.stringify(await scanner.preview(ids()[0]!))).not.toMatch(/archiveEntries|report.pdf/);
  });

  it('withholds ZIP directory claims if the unread source hits its cap', async () => {
    const source = new TextDecoder().decode(loadFixture('archives/later-shortcut.eml')) + '\n' + 'a'.repeat(256 * 1024);
    fetchMock.mockImplementation(async () => new Response(source, { headers: { 'Content-Type': 'message/rfc822' } }));
    tbody().append(row('1', 'Later shortcut'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()?.partial).toBe(1));
    expect(tbody().querySelector(BADGE)?.getAttribute('title')).toContain('無法完整檢查目錄');
    const response = await scanner.preview(ids()[0]!);
    expect(response).toMatchObject({ ok: true, preview: { partial: true, filenames: ['package.zip'] } });
    expect(JSON.stringify(response)).not.toMatch(/archiveEntries|report.pdf/);
    expect((await analyzeEml(source)).score).toBe(8);
  });

  it('scans only the eligible unread rows, keeps status passive and reuses completed results after rerender or read-state changes', async () => {
    const first = row('1', 'Shared subject');
    const second = row('2', 'Shared subject', 'message unread selected');
    tbody().append(first, second, row('3', 'Read', 'message'), row('99', 'Thread', 'message unreadchildren'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()?.scanned).toBe(2));
    expect(requested().map((url) => url.searchParams.get('_uid'))).toEqual(['1', '2']);
    expect(scanner.status()).toMatchObject({ total: 2, errors: 0, pending: 0, mailboxLabel: 'Inbox' });
    expect(tbody().querySelectorAll(BADGE)).toHaveLength(2);
    expect(second.classList.contains('selected')).toBe(true);
    expect(ids()[0]).not.toBe(ids()[1]);
    const [firstId, secondId] = ids();
    expect(ids()).toEqual([firstId, secondId]);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    const previewOne = await scanner.preview(firstId!);
    const previewTwo = await scanner.preview(secondId!);
    expect(previewOne).toMatchObject({ ok: true, preview: { text: 'Message 1' } });
    expect(previewTwo).toMatchObject({ ok: true, preview: { text: 'Message 2' } });
    expect(fetchMock).toHaveBeenCalledTimes(4);

    second.classList.remove('unread');
    expect(scanner.status()?.total).toBe(1);
    expect(second.querySelector(BADGE)).toBeNull();
    expect(await scanner.preview(secondId!)).toEqual({ ok: false, error: 'stale' });
    second.classList.add('unread');
    expect(scanner.status()?.scanned).toBe(2);
    expect(ids()[1]).not.toBe(secondId);

    const replacement = row('1', 'Shared subject');
    first.replaceWith(replacement);
    await vi.waitFor(() => expect(replacement.querySelector(BADGE)).not.toBeNull(), { timeout: 1500 });
    expect(await scanner.preview(firstId!)).toEqual({ ok: false, error: 'stale' });
    expect(fetchMock).toHaveBeenCalledTimes(4);

    tbody().append(row('4', 'Shared subject'));
    // Polling immediately after insertion may drain the observer records.
    expect(scanner.status()?.pending).toBe(1);
    await vi.waitFor(() => expect(scanner.status()?.scanned).toBe(3), { timeout: 1500 });
    expect(fetchMock).toHaveBeenCalledTimes(5);
  });

  it('reports an unrecognized list and skips hidden children, summaries and invalid UIDs', () => {
    tbody().append(row('1', 'Unknown', 'unread'));
    scanner.setEnabled(true);
    expect(scanner.status()).toMatchObject({ unreadUnknown: true, total: 0 });
    const child = row('2', 'Hidden child');
    child.style.display = 'none';
    tbody().replaceChildren(
      child,
      row('3', 'Thread', 'message unroot'),
      row('4-OtherFolder', 'Another folder'),
      row('4294967296', 'Invalid UID'),
    );
    expect(scanner.status()).toMatchObject({ unreadUnknown: false, total: 0 });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('marks a capped message partial until a full scan can see the late attachment', async () => {
    const source = new TextDecoder().decode(loadFixture('attachments/multiple-suffix.eml'))
      .replace('http://example.test/', 'http://example.test/\n' + ('x'.repeat(900) + '\n').repeat(300));
    fetchMock.mockImplementation(async () => new Response(source, { headers: { 'Content-Type': 'message/rfc822' } }));
    tbody().append(row('1', 'Attachment checks'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()).toMatchObject({ scanned: 1, partial: 1, top: [] }));
    expect(await scanner.preview(ids()[0]!)).toMatchObject({
      ok: true, preview: { partial: true, hosts: ['example.test'], filenames: [] },
    });
    expect(await analyzeEml(source)).toMatchObject({ score: 8, level: 'danger' });
  });

  it('bounds and cancels the source read and lists partial results', async () => {
    const cap = 256 * 1024;
    const bytes = new TextEncoder().encode(
      'From: student@example.test\r\nSubject: Shared subject\r\n\r\n' + 'x'.repeat(cap + 5),
    );
    const cancel = vi.fn();
    fetchMock.mockImplementation(async () => new Response(new ReadableStream({
      start(controller) { controller.enqueue(bytes); },
      cancel,
    })));
    tbody().append(row('1', 'Shared subject'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()).toMatchObject({ scanned: 1, partial: 1 }));
    expect(scanner.status()?.previews[0]?.partial).toBe(true);
    expect(await scanner.preview(ids()[0]!)).toMatchObject({ ok: true, preview: { partial: true, truncated: true } });
    expect(cancel).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0]?.[1]).toEqual({
      mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store', signal: expect.any(AbortSignal),
    });
    expect(requested().every((url) => url.searchParams.get('_action') === 'viewsource'
      && url.searchParams.get('_token') === token)).toBe(true);
  });

  it('reports fetch and subject mismatch as errors and retries in a new row lifetime', async () => {
    const rowOne = row('1', 'Shared subject');
    const rowTwo = row('2', 'Shared subject');
    tbody().append(rowOne, rowTwo);
    fetchMock.mockResolvedValueOnce(new Response('<html>synthetic login</html>', { headers: { 'Content-Type': 'text/html' } }))
      .mockResolvedValueOnce(mail('Unrelated', 'Other mail'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()).toMatchObject({ errors: 2, scanned: 0, pending: 0, previews: [] }));
    expect(rowOne.querySelector<HTMLElement>(BADGE)?.dataset.state).toBe('error');
    rowOne.replaceWith(row('1', 'Shared subject'));
    await vi.waitFor(() => expect(scanner.status()?.scanned).toBe(1), { timeout: 1500 });
    expect(scanner.status()?.errors).toBe(1);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});

describe('explicit preview', () => {
  it('keeps MIME evidence out of list status and exposes both versions and partial coverage on demand', async () => {
    const names = ['destination', 'request', 'incomplete'];
    const rows = names.map((name, index) => row(String(index + 1), 'MIME ' + name));
    tbody().append(...rows);
    fetchMock.mockImplementation(async input => {
      const index = Number(new URL(String(input)).searchParams.get('_uid')) - 1;
      return new Response(new Uint8Array(loadFixture('mime/' + names[index] + '.eml')));
    });
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()?.scanned).toBe(3));
    expect(scanner.status()).toMatchObject({ partial: 1, top: [{ score: 3, subject: 'MIME destination' }] });
    expect(JSON.stringify(scanner.status())).not.toMatch(/other.test|ref=sample|驗證碼|View report/);
    expect(rows[2]!.querySelector<HTMLElement>(BADGE)?.title).toContain('無法比較版本');
    expect(await scanner.preview(ids()[0]!)).toMatchObject({
      ok: true, warnings: expect.arrayContaining(['純文字 reports.example.test，HTML other.test']),
      preview: { mimeConflict: true, alternateText: 'View report', partial: false },
    });
    expect(await scanner.preview(ids()[1]!)).toMatchObject({
      ok: true, warnings: [MISSING_AUTH_WARNING, expect.stringContaining('驗證碼')], preview: { mimeConflict: true },
    });
    expect(await scanner.preview(ids()[2]!)).toMatchObject({
      ok: true, warnings: [expect.stringContaining('無法比較版本'), MISSING_AUTH_WARNING], preview: { partial: true },
    });
    expect(rows.every(r => r.classList.contains('unread'))).toBe(true);
    expect(requested().map(url => url.searchParams.get('_action'))).toEqual(Array(6).fill('viewsource'));
  });

  it('reports protocol decisions including zero-point warnings without contacting the targets', async () => {
    const source = loadFixture('protocol/links.eml');
    const entry = row('1', 'Protocol guard');
    tbody().append(entry);
    fetchMock.mockImplementation(async () => new Response(new Uint8Array(source)));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()?.scanned).toBe(1));
    expect(scanner.status()?.top[0]?.score).toBe(3);
    const result = await scanner.preview(ids()[0]!);
    if (!result.ok) throw new Error('preview unavailable');
    expect(result.preview.hosts).toEqual(['ordinary.example', 'news.example']);
    expect(result.warnings).toContain('連結使用未加密的 HTTP');
    expect(result.warnings).toContain('連結使用不安全的通訊協定');
    expect(result.warnings).toContain('無法確認連結目的地');
    expect(JSON.stringify(result)).not.toMatch(/synthetic-only|data:,|demo-unknown:/);
    expect(entry.classList.contains('unread')).toBe(true);
    expect(requested().map(url => url.searchParams.get('_action'))).toEqual(['viewsource', 'viewsource']);
  });

  it('counts affected mails, keeps privacy separate from scores and fetches only source bytes', async () => {
    const pixel = row('1', 'Newsletter - repeated small image');
    const logo = row('2', 'Newsletter - remote logo only');
    tbody().append(pixel, logo);
    fetchMock.mockImplementation(async input => {
      const url = new URL(String(input));
      const file = url.searchParams.get('_uid') === '1' ? 'possible-pixel' : 'remote-logo';
      return new Response(new Uint8Array(loadFixture('privacy/' + file + '.eml')));
    });
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(scanner.status()?.scanned).toBe(2));
    const status = scanner.status()!;
    expect(status).toMatchObject({ withRemoteResources: 2, withPossiblePixels: 1, top: [], levels: { safe: 2 } });
    expect(status.previews.map(p => p.privacy)).toEqual(['pixel', 'remote']);
    expect(JSON.stringify(status)).not.toContain('pixel.example');
    const result = await scanner.preview(ids()[0]!);
    if (!result.ok) throw new Error('preview unavailable');
    expect(result.warnings).toEqual([MISSING_AUTH_WARNING]);
    expect(result.privacy).toHaveLength(2);
    expect(result.resources).toMatchObject([
      { host: 'images.example', suspected: false },
      { host: 'pixel.example', suspected: true, width: 1, height: 1 },
    ]);
    expect(JSON.stringify(result.privacy)).toContain('pixel.example');
    expect(JSON.stringify(result)).not.toMatch(/open\.gif|synthetic-only/);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(requested().every(url => url.origin === location.origin &&
      url.searchParams.get('_action') === 'viewsource')).toBe(true);
    fetchMock.mockResolvedValueOnce(mail('Newsletter - repeated small image', 'Plain text only'));
    expect(await scanner.preview(ids()[0]!)).toMatchObject({ ok: true, privacy: [] });
    pixel.classList.remove('unread');
    expect(scanner.status()).toMatchObject({ withRemoteResources: 1, withPossiblePixels: 0 });
  });

  it('coalesces simultaneous reads and rejects expired sessions, unknown IDs and mismatched source', async () => {
    tbody().append(row('1', 'Shared subject'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(ids()).toHaveLength(1));
    const [id] = ids();
    expect(await scanner.preview('unknown-id')).toEqual({ ok: false, error: 'stale' });
    const held = deferredResponse();
    fetchMock.mockReturnValueOnce(held.promise);
    const one = scanner.preview(id!);
    const two = scanner.preview(id!);
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    held.finish(mail('Shared subject', 'Synthetic excerpt'));
    expect(await one).toMatchObject({ ok: true, preview: { text: 'Synthetic excerpt' } });
    expect(await one).toEqual(await two);
    expect(JSON.stringify(await one)).not.toMatch(/recipient@example|synthetic-token/);

    fetchMock.mockResolvedValueOnce(new Response('<html>Sign in again</html>'));
    expect(await scanner.preview(id!)).toEqual({ ok: false, error: 'failed' });
    fetchMock.mockResolvedValueOnce(mail('Shared subject from another row', 'Different body'));
    expect(await scanner.preview(id!)).toEqual({ ok: false, error: 'stale' });
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it('expires a preview during a folder change even when the new folder has the same UID and subject', async () => {
    const oldRow = row('7', 'Shared subject');
    const link = document.createElement('a');
    link.href = '?_task=mail&_action=show&_uid=7&_mbox=INBOX';
    link.textContent = 'Shared subject';
    oldRow.cells[0]!.replaceChildren(link);
    tbody().append(oldRow);
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(ids()).toHaveLength(1));
    const [oldId] = ids();
    const held = deferredResponse();
    fetchMock.mockReturnValueOnce(held.promise);
    const preview = scanner.preview(oldId!);
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));

    folder().setAttribute('rel', 'Archive');
    expect(await preview).toEqual({ ok: false, error: 'stale' });
    expect(scanner.status()?.total).toBe(0);
    tbody().replaceChildren(row('7', 'Shared subject'));
    await vi.waitFor(() => expect(ids()).toHaveLength(1), { timeout: 1500 });
    const [newId] = ids();
    expect(newId).not.toBe(oldId);
    expect(requested().map((url) => url.searchParams.get('_mbox'))).toEqual(['INBOX', 'INBOX', 'Archive']);
    held.finish(mail('Shared subject', 'Old folder confidential'));
    expect(await scanner.preview(oldId!)).toEqual({ ok: false, error: 'stale' });
    expect(await scanner.preview(newId!)).toMatchObject({ ok: true, preview: { text: 'Message 7' } });
  });

  it('invalidates the ID on a page change and on a transient read-state change', async () => {
    const visible = row('1', 'Shared subject');
    tbody().append(visible);
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(ids()).toHaveLength(1));
    const [original] = ids();
    history.replaceState({}, '', '?_task=mail&_page=2');
    expect(await scanner.preview(original!)).toEqual({ ok: false, error: 'stale' });

    const [onSecondPage] = ids();
    visible.classList.remove('unread');
    visible.classList.add('unread');
    expect(await scanner.preview(onSecondPage!)).toEqual({ ok: false, error: 'stale' });
    expect(ids()[0]).not.toBe(onSecondPage);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('drops queued work on disable and ignores pre-disable scans after rapid re-enable', async () => {
    tbody().append(row('1', 'Shared subject'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(ids()).toHaveLength(1));
    const [id] = ids();
    const heldTwo = deferredResponse();
    const heldThree = deferredResponse();
    fetchMock.mockReturnValueOnce(heldTwo.promise).mockReturnValueOnce(heldThree.promise);
    tbody().append(row('2', 'Shared subject'), row('3', 'Shared subject'));
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3), { timeout: 1500 });
    const queued = scanner.preview(id!);
    scanner.setEnabled(false);
    expect(await queued).toEqual({ ok: false, error: 'stale' });
    expect(await scanner.preview(id!)).toEqual({ ok: false, error: 'unavailable' });
    expect(tbody().querySelectorAll(BADGE)).toHaveLength(0);

    scanner.setEnabled(true);
    heldTwo.finish(mail('Unrelated', 'A stale error'));
    heldThree.finish(mail('Unrelated', 'A stale error'));
    await vi.waitFor(() => expect(scanner.status()).toMatchObject({ scanned: 3, errors: 0 }));
    expect(requested().map((url) => url.searchParams.get('_uid'))).toEqual(['1', '2', '3', '2', '3']);
    expect(await scanner.preview(id!)).toEqual({ ok: false, error: 'stale' });
  });
});

it('counts link privacy separately, redacts identifiers in previews and keeps unread rows unchanged', async () => {
  const entry = row('1', 'URL privacy example');
  const plain = row('2', 'Plain link');
  tbody().append(entry, plain);
  fetchMock.mockImplementation(async input =>
    new URL(String(input)).searchParams.get('_uid') === '1'
      ? new Response(new Uint8Array(loadFixture('privacy/url-privacy.eml')))
      : mail('Plain link', 'Article https://news.example/read?email=synthetic-secret%40example.org'));
  scanner.setEnabled(true);
  await vi.waitFor(() => expect(scanner.status()?.scanned).toBe(2));
  const status = scanner.status()!;
  expect(status).toMatchObject({ withRemoteResources: 0, withLinkPrivacy: 2, withPossiblePixels: 0, top: [] });
  expect(status.previews.map(p => p.privacy)).toEqual(['link', 'link']);
  const badge = entry.querySelector<HTMLElement>(BADGE)!;
  expect(badge.title).toContain('追蹤點擊');
  expect(badge.title).not.toContain('資源是否已載入');
  const results = await Promise.all(ids().map(id => scanner.preview(id)));
  expect(results[0]).toMatchObject({
    ok: true, warnings: [MISSING_AUTH_WARNING], privacy: [
      { title: '2 個連結可能追蹤點擊', evidence: 'news.example' },
      { title: expect.stringContaining('收件者學號'), evidence: 'news.example' },
    ],
  });
  expect(results[1]).toMatchObject({ ok: true, preview: { text: expect.stringContaining('網址細節已隱藏') } });
  expect(JSON.stringify([badge.title, status, results])).not.toMatch(/b12345678|synthetic-|utm_|%40/);
  expect(requested().map(url => url.searchParams.get('_action'))).toEqual(Array(4).fill('viewsource'));
  expect([entry, plain].every(r => r.classList.contains('unread'))).toBe(true);
});
