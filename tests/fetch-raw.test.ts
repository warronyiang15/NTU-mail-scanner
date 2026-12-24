// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://wmail1.cc.ntu.edu.tw/rc/?_task=mail"}
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fetchRawMail } from '../src/platforms/ntu-webmail/fetch-raw';
import { MAIL_SOURCE_TIMEOUT_MS, MAX_MAIL_SOURCE_BYTES } from '../src/core/parse/source';

const msg = { uid: '1', mbox: 'INBOX', action: 'show' };
afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); });

describe('raw mail download boundaries', () => {
  it('stops downloading at the global cap and retains an overflow byte for partial-source detection', async () => {
    const cancel = vi.fn();
    const prefix = new TextEncoder().encode('From: test@example.org\r\n\r\n');
    const stream = new ReadableStream<Uint8Array>({ start(c) {
      c.enqueue(prefix);
      c.enqueue(new Uint8Array(MAX_MAIL_SOURCE_BYTES + 100));
    }, cancel });
    const fetchMock = vi.fn(async () => new Response(stream));
    vi.stubGlobal('fetch', fetchMock);
    expect((await fetchRawMail(msg))?.byteLength).toBe(MAX_MAIL_SOURCE_BYTES + 1);
    expect(cancel).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0]).toMatchObject([expect.any(String), {
      credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store', signal: expect.any(AbortSignal),
    }]);
  });

  it('aborts a stalled server request after the download deadline', async () => {
    vi.useFakeTimers();
    vi.stubGlobal('fetch', vi.fn((_: unknown, options: RequestInit) => new Promise((_, reject) => {
      options.signal!.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
    })));
    const result = fetchRawMail(msg);
    await vi.advanceTimersByTimeAsync(MAIL_SOURCE_TIMEOUT_MS);
    expect(await result).toBeNull();
  });

  it.each(['text/html', 'application/xhtml+xml'])('rejects a %s login/error response', async contentType => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('<html>login</html>', { headers: { 'Content-Type': contentType } })));
    expect(await fetchRawMail(msg)).toBeNull();
  });
});
