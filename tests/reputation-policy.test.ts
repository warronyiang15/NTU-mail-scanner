import { afterEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_CONFIG, DEFAULT_POLICY } from '../src/core/config';
import { parseEml } from '../src/core/parse/mime';
import { scanMail } from '../src/core/engine';
import { startReports } from '../src/reputation/client';
import { fileMode, MAX_FILE, publicUrl, sha256, validOptions } from '../src/reputation/policy';
import { OFF, type Policy, type RequestItem, type Scope } from '../src/reputation/types';
import { loadFixture } from './helpers';

const all: Policy = { enabled: true, ready: true, revision: 'test', hashes: true, uploads: true, urls: true, extensions: ['pdf'] };
const file = (filename: string, content = new TextEncoder().encode('%PDF-sample')) =>
  ({ filename, content, size: content.length, mimeType: 'application/octet-stream' });
const raw = loadFixture('navigation/reputation.eml');

afterEach(() => vi.unstubAllGlobals());

describe('VirusTotal consent and public URL filtering', () => {
  it('rejects malformed settings, wildcards, aliases and empty selections', () => {
    expect(validOptions(OFF)).toBe(true);
    expect(validOptions(all)).toBe(true);
    for (const extensions of [null, [], ['*'], ['pdf', 'pdf'], ['.pdf'], ['PDF'], ['unknown']]) {
      expect(validOptions({ ...all, extensions })).toBe(false);
    }
    expect(validOptions({ ...all, uploads: 1 })).toBe(false);
  });

  it.each([
    'http://localhost/', 'http://127.1', 'http://10.0.0.3', 'https://[::1]', 'http://169.254.169.254/',
    'https://192.168.1.2.nip.io', 'https://office.internal', 'mailto:abc@example.com', 'file:///notes',
    'https://abc:secret@example.org/', 'https://www.example.com:444/', 'https://example.com/invitation',
    'https://example.com/login', 'https://example.com/reset/a', 'https://example.com/oauth',
    'https://example.com/news?id=123', 'https://example.com/a%40b.com', 'https://example.com/x#token',
    'https://example.com/550e8400-e29b-41d4-a716-446655440000', 'https://example.com/?X-Amz-Signature=test',
    'https://example.com/abc?q=foo', 'https://example.com/one-time', 'https://alice.example.com/',
    'https://example.com/%72eset', 'https://example.com/../news', 'https://example.com/a?next=https://other.com',
  ])('keeps %s local', url => expect(publicUrl(url)).toBeUndefined());

  it('checks exact public URLs and applies the blocklist before querying', () => {
    const url = 'https://www.example.com/news?page=2';
    expect(publicUrl(url)).toBe(url);
    DEFAULT_CONFIG.userBlockDomains.push('example.com');
    try { expect(publicUrl(url)).toBeUndefined(); } finally { DEFAULT_CONFIG.userBlockDomains.pop(); }
  });

  it('evaluates all independent consent switches without an implicit fallback', () => {
    for (let mask = 0; mask < 64; mask++) {
      const [enabled, ready, uploads, hashes, attachmentScan, selected] =
        [1, 2, 4, 8, 16, 32].map(n => !!(mask & n)) as [boolean, boolean, boolean, boolean, boolean, boolean];
      const vt = { ...all, enabled, ready, uploads, hashes, extensions: [selected ? 'pdf' : 'txt'] };
      const expected = enabled && ready && attachmentScan ? uploads && selected ? 'upload' : hashes ? 'hash' : undefined : undefined;
      expect(fileMode(file('sample.PDF'), { linkScan: false, attachmentScan, vt }, true)).toBe(expected);
    }
  });

  it('requires complete bytes and a literal, unambiguous final suffix with consistent type', () => {
    for (const example of [
      file(''), file('report.pdf.exe'), file('note.pdf.'), file('report.PＤＦ'), file('report.p\u200bdf'),
      file('a\u202e.pdf'), file('report..pdf'), file('folder/report.pdf'), file('report．pdf'), file('image.jpg'),
      file('example.pdf', new TextEncoder().encode('GIF89a')), file('disguised.pdf', new TextEncoder().encode('<html>')),
      file('report.exe.pdf'),
    ]) {
      expect(fileMode(example, { ...DEFAULT_POLICY, vt: all }, true)).toBe('hash');
      expect(fileMode(example, { ...DEFAULT_POLICY, vt: { ...all, hashes: false } }, true)).toBeUndefined();
    }
    const pdf = file('a.pdf');
    for (const sample of [{ ...pdf, content: null }, { ...pdf, size: 999 }, file('a.pdf', new Uint8Array(MAX_FILE + 1))]) {
      expect(fileMode(sample, { ...DEFAULT_POLICY, vt: all }, true)).toBeUndefined();
    }
    expect(fileMode(pdf, { ...DEFAULT_POLICY, vt: all }, false)).toBeUndefined();
  });

  it('hashes exactly the supplied view including offsets, independent of the filename', async () => {
    const view = new TextEncoder().encode('xabcx').subarray(1, 4);
    expect(await sha256(view)).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    const first = file('same.pdf', view);
    const next = file('same.pdf');
    expect(await sha256(first.content)).not.toEqual(await sha256(next.content));
  });
});

function fakePort() {
  const requests: Array<{ scope: Scope; item: RequestItem }> = [];
  let reply: (msg: unknown) => void;
  const port = {
    onMessage: { addListener: (fn: typeof reply) => { reply = fn; } },
    onDisconnect: { addListener: vi.fn() }, disconnect: vi.fn(),
    postMessage: (message: typeof requests[number]) => { requests.push(message); },
  };
  vi.stubGlobal('chrome', { runtime: { connect: () => port } });
  return { requests, port, answer: (slot: string) => reply({ slot, report: { state: 'flagged' } }) };
}

describe('binding reports to parsed messages', () => {
  it.each(['list', 'open', 'manual'] as const)('binds %s items, isolates scores and drops stale responses', async source => {
    const { requests, port, answer } = fakePort();
    const mail = await parseEml(raw, DEFAULT_CONFIG, { verifyFiles: true });
    const update = vi.fn();
    let valid = true;
    const stop = startReports(mail, { ...DEFAULT_POLICY, vt: all }, source, 'INBOX/42', () => valid, update);
    try {
      await vi.waitFor(() => expect(requests).toHaveLength(3));
      expect(requests.map(r => r.item.kind)).toEqual(['url', 'hash', 'upload']);
      expect(requests.every(r => r.scope.source === source && r.scope.id === 'INBOX/42')).toBe(true);
      expect(requests[1]?.item).not.toHaveProperty('filename');
      expect(requests[1]?.item).not.toHaveProperty('data');
      expect(requests[2]?.item.data).toBe('JVBERi0xLjQKJSVFT0YK');
      expect(JSON.stringify(requests)).not.toMatch(/synthetic|sample.txt|student@/);
      answer('u0');
      expect(update.mock.lastCall?.[1]).toEqual(['https://example.com/news']);
      expect(scanMail(mail, DEFAULT_POLICY).verdict.score).toBe(0);
      const count = update.mock.calls.length;
      valid = false;
      answer('f1');
      expect(update).toHaveBeenCalledTimes(count);
      expect(port.disconnect).toHaveBeenCalled();
    } finally { stop(); }
  });

  it('never transmits on disabled scans, truncated sources, unverified file parts or stale selections', async () => {
    const { requests } = fakePort();
    const cut = new TextDecoder().decode(raw).split('--local-example--')[0]!;
    const partial = await parseEml(raw, DEFAULT_CONFIG, { verifyFiles: true, sourceCapped: true });
    const truncated = await parseEml(cut, DEFAULT_CONFIG, { verifyFiles: true });
    const complete = await parseEml(raw, DEFAULT_CONFIG, { verifyFiles: true });
    const policy = { ...DEFAULT_POLICY, vt: all };
    const run = (mail: typeof complete, rules: typeof policy, valid = true) =>
      startReports(mail, rules, 'open', 'INBOX/42', () => valid, vi.fn());
    const stops = [run(partial, policy), run(truncated, { ...policy, linkScan: false }), run(complete, policy, false),
      run(complete, { ...policy, linkScan: false, attachmentScan: false }),
      run(complete, { ...policy, vt: { ...all, ready: false } }), run(complete, { ...policy, vt: { ...all, enabled: false } })];
    await new Promise(resolve => setTimeout(resolve, 20));
    stops.forEach(stop => stop());
    expect(requests).toEqual([]);
  });
});
