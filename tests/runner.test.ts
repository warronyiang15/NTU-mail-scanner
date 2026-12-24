// @vitest-environment jsdom
import { expect, it, vi } from 'vitest';
import { startScanner } from '../src/platforms/runner';
import { DEFAULT_POLICY } from '../src/core/config';
import { LLM_OPTIONS } from '../src/llm/types';
import { loadFixture } from './helpers';

it.each(['rejected', 'unavailable'])('shows incomplete coverage for %s source and withholds external checks', async state => {
  const anchor = document.createElement('div');
  document.body.append(anchor);
  const sendMessage = vi.fn();
  vi.stubGlobal('chrome', { runtime: { sendMessage } });
  const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
  const scanner = startScanner({
    name: 'test', getOpenMessage: () => ({ id: 'INBOX/25', anchor }),
    fetchRawEml: async () => state === 'unavailable' ? null : 'From: test@example.org\r\nX-Large: ' + 'x'.repeat(256 * 1024) + '\r\n\r\ntext',
    readFromDom: () => null,
  });
  try {
    scanner.setEnabled(true, { ...DEFAULT_POLICY, llm: {
      ...LLM_OPTIONS, enabled: true, body: true, configured: true, ready: true, revision: 'test',
    } });
    const panel = () => document.querySelector('[data-ntu-mail-scanner]')?.shadowRoot;
    await vi.waitFor(() => expect(panel()?.textContent).toContain('掃描不完整'));
    expect(panel()?.textContent).toContain('需要完整的原始信件');
    expect(sendMessage).not.toHaveBeenCalled();
  } finally {
    scanner.setEnabled(false);
    anchor.remove();
    warning.mockRestore();
    vi.unstubAllGlobals();
  }
});

it('lists hyperlink destinations in the opened message and respects the link scanning setting', async () => {
  const anchor = document.createElement('div');
  document.body.append(anchor);
  const raw = [
    'Subject: Course links', 'MIME-Version: 1.0', 'Content-Type: text/html; charset=UTF-8', '',
    '<a href="https://example.test/watch?v=123&amp;list=4#chapter">NTU COOL</a>',
    '<a href="https://example.test/other">&lt;img src=x&gt;</a>',
    '<a href="https://demo:secret@example.test/download">Download</a>',
  ].join('\r\n');
  const scanner = startScanner({
    name: 'test', getOpenMessage: () => ({ id: 'INBOX/24', anchor }),
    fetchRawEml: async () => raw, readFromDom: () => null,
  });
  const panel = () => document.querySelector('[data-ntu-mail-scanner]')?.shadowRoot;
  try {
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(panel()?.querySelector('.link-destinations summary')?.textContent).toBe('連結目的地（3）'));
    const section = panel()!.querySelector('.link-destinations')!;
    expect(section.querySelector('li > bdi')?.textContent).toBe('NTU COOL');
    expect([...section.querySelectorAll('code')].map(node => node.textContent)).toEqual([
      'https://example.test/watch?v=123&list=4#chapter',
      'https://example.test/other',
      'https://example.test/download',
    ]);
    expect(section.textContent).toContain('<img src=x>');
    expect(section.textContent).not.toContain('demo:secret');
    expect(section.querySelector('a, img')).toBeNull();

    scanner.setEnabled(true, { ...DEFAULT_POLICY, linkScan: false });
    await vi.waitFor(() => expect(panel()?.textContent).toContain('連結掃描已關閉'));
    expect(panel()?.querySelector('.link-destinations')).toBeNull();
  } finally {
    scanner.setEnabled(false);
    anchor.remove();
  }
});

it('ignores a delayed source response after rapid changes to opened-mail scanning', async () => {
  const anchor = document.createElement('div');
  document.body.append(anchor);
  let finish!: (raw: Uint8Array) => void;
  const delayed = new Promise<Uint8Array>(resolve => { finish = resolve; });
  const getOpenMessage = vi.fn(() => ({ id: 'inbox/1', anchor }));
  const fetchRawEml = vi.fn(async () => loadFixture('attachments/signature-mismatch.eml'))
    .mockReturnValueOnce(delayed);
  const scanner = startScanner({
    name: 'test', getOpenMessage, fetchRawEml, readFromDom: () => null,
  });
  const panel = () => document.querySelector('[data-ntu-mail-scanner]')?.shadowRoot?.querySelector('.panel');
  try {
    scanner.setEnabled(true);
    scanner.setEnabled(true, { linkScan: true, attachmentScan: false });
    await vi.waitFor(() => expect(panel()?.textContent).toContain('附件掃描已關閉'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(panel()?.textContent).toContain('3/10'));
    const current = panel();
    getOpenMessage.mockClear();
    finish(loadFixture('attachments/multiple-suffix.eml'));
    await vi.waitFor(() => expect(getOpenMessage).toHaveBeenCalled());
    expect(panel()).toBe(current);
    expect(panel()?.textContent).toContain('photo.jpg');
    expect(fetchRawEml).toHaveBeenCalledTimes(3);
  } finally {
    scanner.setEnabled(false);
    anchor.remove();
  }
});

it('adds an independent AI score after rendering the opened-mail local verdict', async () => {
  const anchor = document.createElement('div');
  document.body.append(anchor);
  let reply!: (value: unknown) => void;
  const provider = new Promise(resolve => { reply = resolve; });
  const sendMessage = vi.fn(() => provider);
  vi.stubGlobal('chrome', { runtime: { sendMessage } });
  const scanner = startScanner({
    name: 'test', getOpenMessage: () => ({ id: 'INBOX/23', anchor }),
    fetchRawEml: async () => loadFixture('attachments/signature-mismatch.eml'), readFromDom: () => null,
  });
  const view = () => document.querySelector('[data-ntu-mail-scanner]')?.shadowRoot;
  try {
    scanner.setEnabled(true, { ...DEFAULT_POLICY, llm: {
      ...LLM_OPTIONS, enabled: true, body: true, configured: true, ready: true, revision: 'test',
    } });
    await vi.waitFor(() => expect(view()?.querySelector('.llm')?.textContent).toContain('分析中'));
    expect(view()?.querySelector('.score')?.textContent).toBe('3/10');
    expect(sendMessage).toHaveBeenCalledWith(expect.objectContaining({ type: 'llm/score', id: 'INBOX/23', revision: 'test' }));
    reply({ state: 'done', score: 8, reasons: ['要求在網頁輸入郵件密碼'] });
    await vi.waitFor(() => expect(view()?.querySelector('.llm')?.textContent).toContain('8/10'));
    expect(view()?.querySelector('.score')?.textContent).toBe('3/10');
  } finally {
    scanner.setEnabled(false);
    anchor.remove();
    vi.unstubAllGlobals();
  }
});
