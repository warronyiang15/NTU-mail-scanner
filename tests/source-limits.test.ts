import { afterEach, describe, expect, it, vi } from 'vitest';
import { analyzeMailDetailed } from '../src/core/engine';
import { parseEml } from '../src/core/parse/mime';
import { MAX_HTML_ITEMS } from '../src/core/parse/html-limits';
import { MAIL_SOURCE_TIMEOUT_MS, MAX_MAIL_SOURCE_BYTES, sourcePrefix } from '../src/core/parse/source';
import { TEST_CONFIG } from './helpers';

afterEach(() => vi.useRealTimers());

describe('bounded mail source', () => {
  it('bounds UTF-8 strings, typed views and blobs without breaking multibyte text', async () => {
    const bytes = Uint8Array.of(0, 1, 2, 3, 4);
    expect(await sourcePrefix(bytes.subarray(1, 4), 2)).toEqual({ bytes: Uint8Array.of(1, 2), clipped: true });
    expect(await sourcePrefix(bytes.buffer, 2)).toEqual({ bytes: Uint8Array.of(0, 1), clipped: true });
    expect(await sourcePrefix(new Blob([bytes]), 2)).toEqual({ bytes: Uint8Array.of(0, 1), clipped: true });
    const result = await sourcePrefix('臺大通知', 7);
    expect(new TextDecoder('utf-8', { fatal: true }).decode(result.bytes)).toBe('臺大');
    expect(result.clipped).toBe(true);
  });

  it('cancels oversized streams and marks their source incomplete', async () => {
    const cancel = vi.fn();
    const stream = new ReadableStream<Uint8Array>({ start: c => c.enqueue(Uint8Array.of(1, 2, 3)), cancel });
    expect(await sourcePrefix(stream, 2)).toEqual({ bytes: Uint8Array.of(1, 2), clipped: true });
    expect(cancel).toHaveBeenCalledOnce();
    expect(stream.locked).toBe(false);
  });

  it('times out a stalled source and releases its reader', async () => {
    vi.useFakeTimers();
    const cancel = vi.fn();
    const stream = new ReadableStream<Uint8Array>({ cancel });
    const result = expect(sourcePrefix(stream, 2)).rejects.toThrow('timed out');
    await vi.advanceTimersByTimeAsync(MAIL_SOURCE_TIMEOUT_MS);
    await result;
    expect(cancel).toHaveBeenCalledOnce();
    expect(stream.locked).toBe(false);
  });

  it('marks oversized mail incomplete before MIME parsing and does not verify its attachments', async () => {
    const raw = ['From: test@example.org', 'Content-Type: multipart/mixed; boundary=parts', '',
      '--parts', 'Content-Type: text/plain', 'Content-Disposition: attachment; filename=notes.txt', '', 'meeting notes',
      '--parts', 'Content-Type: text/plain', '', 'x'.repeat(MAX_MAIL_SOURCE_BYTES), '--parts--'].join('\r\n');
    const mail = await parseEml(raw, TEST_CONFIG, { verifyFiles: true });
    expect(mail.sourceCapped).toBe(true);
    expect(mail.text.length).toBeLessThan(MAX_MAIL_SOURCE_BYTES);
    expect(analyzeMailDetailed(mail).coverage).toContain('source-cap');
    expect(mail.attachments).toHaveLength(1);
    expect(mail.attachments.every(a => !('verified' in a && a.verified))).toBe(true);
  });

  it('rejects excessive MIME nesting instead of exhausting the parser', async () => {
    let raw = 'Content-Type: text/plain\r\n\r\nnormal text';
    for (let i = 0; i < 40; i++) raw = `Content-Type: multipart/mixed; boundary=b${i}\r\n\r\n--b${i}\r\n${raw}\r\n--b${i}--`;
    await expect(parseEml(raw, TEST_CONFIG)).rejects.toThrow();
  });

  it('bounds link extraction before creating an unbounded list and reports incomplete coverage', async () => {
    const raw = 'From: test@example.org\r\n\r\n' + Array.from({ length: MAX_HTML_ITEMS + 20 }, (_, i) =>
      `https://example.org/resource/${i}`).join('\n');
    const mail = await parseEml(raw, TEST_CONFIG);
    expect(mail.links).toHaveLength(MAX_HTML_ITEMS + 1);
    expect(analyzeMailDetailed(mail).coverage).toContain('analysis-limit');
  });
});
