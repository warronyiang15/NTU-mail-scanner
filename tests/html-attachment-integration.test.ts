import { describe, expect, it, vi } from 'vitest';
import { inspectAttachments } from '../src/core/checks/attachments';
import { DEFAULT_POLICY } from '../src/core/config';
import { analyzeEml, scanMail } from '../src/core/engine';
import { createMail } from '../src/core/parse/mail';
import { parseEml } from '../src/core/parse/mime';
import { buildPreview } from '../src/core/preview';
import type { Attachment } from '../src/core/types';
import * as htmlReader from '../src/core/util/html-attachment';
import { MAX_ATTACHMENT_SAMPLE_BYTES, MAX_FILE_SAMPLE_BYTES } from '../src/core/util/file-type';
import { zipFixture } from './archive-fixture';
import { loadFixture, TEST_CONFIG } from './helpers';

const HTML = 'attachment.html';
const COMBINED = 'attachment.html-smuggling';
const { MAX_HTML_ATTACHMENT_BYTES: cap } = htmlReader;
const fixture = (name: string) => loadFixture('html-attachments/' + name + '.eml');
const encode = (text: string) => new TextEncoder().encode(text);
const marker = '<script>function sample(){return new Blob([])}</script>';
const link = '<a href="#fixture" download>Example</a>';
const combined = marker + link;

function file(filename: string, body: string | Uint8Array | null, mimeType = 'application/octet-stream'): Attachment {
  const content = typeof body === 'string' ? encode(body) : body;
  return { filename, mimeType, content, size: content?.length ?? 0 };
}

describe('HTML attachment analysis through MIME, scoring and preview', () => {
  it.each([
    ['static', 3, 'complete'],
    ['indicators', 6, 'complete'],
    ['renamed', 6, 'complete'],
    ['unknown', 3, 'unsupported'],
  ])('handles %s without exposing attachment contents', async (name, score, status) => {
    const raw = fixture(name);
    const mail = await parseEml(raw, TEST_CONFIG);
    const result = scanMail(mail, DEFAULT_POLICY);
    expect(result.verdict).toEqual(await analyzeEml(raw));
    expect(result.verdict.score).toBe(score);
    expect(result.verdict.signals.filter(s => s.category === 'attachment').map(s => s.id))
      .toEqual(score === 6 ? [HTML, COMBINED] : [HTML]);
    expect(result.attachments[0]?.htmlStatus).toBe(status);
    const preview = buildPreview(mail, false, result);
    expect(preview.partial).toBe(status !== 'complete');
    expect(preview.text).toBe('Synthetic attachment inspection example.');
    expect(JSON.stringify({ preview, result })).not.toMatch(/Fixture only|new Blob|#fixture|<script|x-unknown/);
    if (score === 6) expect(preview.attachmentNotes?.[0]?.join()).toContain('產生及下載檔案');
    if (status === 'unsupported') expect(preview.attachmentNotes?.[0]?.join()).toContain('文字編碼');
  });

  it('uses the normalized suffix, MIME type or document prefix without borrowing indicators from other files', () => {
    const split = inspectAttachments([
      file('one.ＨＴＭ', marker), file('two', link, 'application/xhtml+xml'), file('three.dat', '<!DOCTYPE html><p>Static</p>'),
    ]);
    expect(split.items.map(i => i.signals.map(s => s.id))).toEqual([[HTML], [HTML], [HTML]]);
    expect(split.signals.map(s => s.id)).toEqual([HTML]);
    const repeated = inspectAttachments([
      file('first.htm', combined), file('other', combined, 'text/html'), file('renamed.txt', '<html>' + combined),
    ]);
    expect(repeated.signals.map(s => s.id)).toEqual([HTML, COMBINED]);
    expect(repeated.items.map(i => i.signals[1]?.evidence)).toEqual(['first.htm', 'other', 'renamed.txt']);
    expect(repeated.items[2]?.signals[0]?.title).toContain('附件內容');
  });

  it('skips bodies and disabled attachments without invoking the detector', async () => {
    const mail = await parseEml(fixture('indicators'), TEST_CONFIG);
    const spy = vi.spyOn(htmlReader, 'inspectHtmlAttachment');
    try {
      const result = scanMail(mail, { ...DEFAULT_POLICY, attachmentScan: false });
      expect(result.attachments).toEqual([]);
      expect(result.verdict.signals.filter(s => s.category === 'attachment')).toEqual([]);
      expect(buildPreview(mail, false, result).attachmentNotes).toBeUndefined();
      const body = scanMail(createMail({ source: 'eml', html: combined }), DEFAULT_POLICY);
      expect(body.verdict.signals.filter(s => s.category === 'attachment')).toEqual([]);
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });

  it('retains positive evidence on capped sources and marks missing bytes as incomplete', async () => {
    const mail = await parseEml(fixture('indicators'), TEST_CONFIG, { sourceCapped: true });
    const result = scanMail(mail, DEFAULT_POLICY);
    expect(result.coverage).toContain('source-cap');
    expect(result.verdict.score).toBe(6);
    expect(buildPreview(mail, false, result).partial).toBe(true);
    const short = file('part.htm', combined);
    short.size++;
    const partial = inspectAttachments([file('missing.html', null), short]);
    expect(partial.items.map(i => i.htmlStatus)).toEqual(['incomplete', 'incomplete']);
    expect(partial.items.map(i => i.signals.length)).toEqual([1, 2]);
    expect(partial.coverage).toContain('unavailable-bytes');
  });

  it('keeps distinct MIME charsets in order and handles a single-part attachment', async () => {
    const part = (charset: string) => [
      'Content-Type: text/html; charset="' + charset + '"', 'Content-Disposition: attachment; filename=example.html',
      'Content-Transfer-Encoding: base64', '', Buffer.from(combined, 'utf16le').toString('base64'),
    ].join('\r\n');
    const source = ['Content-Type: multipart/mixed; boundary=b', '', '--b', part('unknown'), '--b', part('utf-16le'),
      '--b--', ''].join('\r\n');
    const mail = await parseEml(source, TEST_CONFIG);
    const result = scanMail(mail, DEFAULT_POLICY);
    expect(result.attachments.map(i => i.htmlStatus)).toEqual(['unsupported', 'complete']);
    expect(result.attachments.map(i => i.signals.length)).toEqual([1, 2]);
    expect((await analyzeEml(part('utf-16le'))).score).toBe(6);
    expect(inspectAttachments([file('sample', combined, 'text/html; charset=invalid')]).coverage)
      .toContain('html-unsupported');
  });

  it('stops at the exact byte boundary and honors nonzero offsets', () => {
    const before = ' '.repeat(cap - combined.length) + combined;
    const backing = encode('padding' + before + 'after');
    const atLimit = file('exact.html', backing.subarray(7, 7 + cap));
    const overLimit = file('late.html', marker + ' '.repeat(cap) + link);
    const early = file('early.html', combined + ' '.repeat(cap));
    const result = inspectAttachments([atLimit, overLimit, early]);
    expect(result.items.map(i => i.htmlStatus)).toEqual(['complete', 'limit', 'limit']);
    expect(result.items.map(i => i.signals.length)).toEqual([2, 1, 2]);
    expect(result.coverage).toEqual(['analysis-limit']);
  });

  it('shares the byte budget with signatures and ZIP metadata in both file orders', () => {
    const zip = file('first.zip', zipFixture([{ name: 'report.txt' }], new Uint8Array(60000)));
    const block = file('static.html', '<html>'.padEnd(cap, ' '));
    const late = file('late.htm', ' '.repeat(MAX_FILE_SAMPLE_BYTES) + combined);
    const spy = vi.spyOn(htmlReader, 'inspectHtmlAttachment');
    try {
      const files = [zip, ...Array<Attachment>(8).fill(block), late];
      const result = inspectAttachments(files);
      expect(result.items[0]?.archive?.status).toBe('complete');
      expect(result.items.at(-1)?.htmlStatus).toBe('limit');
      expect(result.signals.map(s => s.id)).toEqual([HTML]);
      const sampled = spy.mock.calls.reduce((total, [content]) => total + (content?.byteLength ?? 0), 0);
      expect(sampled + MAX_FILE_SAMPLE_BYTES + 60000).toBeLessThanOrEqual(MAX_ATTACHMENT_SAMPLE_BYTES);
      expect(inspectAttachments([...files.slice(1), zip]).items.at(-1)?.archive?.status).toBe('limit');
    } finally {
      spy.mockRestore();
    }
  });
});
