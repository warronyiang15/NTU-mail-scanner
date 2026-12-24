import { describe, expect, it } from 'vitest';
import { parseEml } from '../src/core/parse/mime';
import { DEFAULT_CONFIG } from '../src/core/config';

const CRLF = '\r\n';
const part = (type: string, body: string, fields: string[] = []) =>
  ['Content-Type: ' + type, ...fields, '', body].join(CRLF);
const multipart = (kind: string, boundary: string, parts: string[]) =>
  part('multipart/' + kind + '; boundary="' + boundary + '"', [
    ...parts.flatMap(item => ['--' + boundary, item]),
    '--' + boundary + '--',
  ].join(CRLF));
const plain = part('text/plain', 'Original plain text.');
const html = part('text/html', '<p>Original HTML body.</p>');
const alternative = multipart('alternative', 'versions', [plain, html]);
const expected = { plain: 'Original plain text.', html: '<p>Original HTML body.</p>' };
const gatewayHeaders = (lines: number) =>
  ['X-Gateway-Trace: synthetic trace', ...Array<string>(lines).fill('\t' + 'a'.repeat(500)), ''].join(CRLF);
const parse = (raw: string | Uint8Array | Blob | ReadableStream<Uint8Array>, sourceCapped = false) =>
  parseEml(raw, DEFAULT_CONFIG, { sourceCapped });

describe('raw MIME alternatives', () => {
  it('compares both versions after a large top-level gateway header', async () => {
    const result = await parse(gatewayHeaders(40) + alternative);
    expect(result.alternatives).toEqual(expected);
  });

  it('still bounds message and nested-part headers', async () => {
    expect((await parse(gatewayHeaders(140) + alternative)).alternatives).toBe('unavailable');
    const nested = multipart('alternative', 'versions', [gatewayHeaders(40) + plain, html]);
    expect((await parse(nested)).alternatives).toBe('unavailable');
  });

  it('retains only the actual siblings in a mixed message', async () => {
    const raw = multipart('mixed', 'outer', [
      part('text/plain', 'A separate preface.'), alternative,
      part('application/octet-stream', 'data', ['Content-Disposition: attachment; filename="x.dat"']),
    ]);
    const bytes = new TextEncoder().encode('ignored' + raw + 'ignored');
    const result = await parse(bytes.subarray(7, bytes.length - 7));
    expect(result.text).toContain('A separate preface.');
    expect(result.alternatives).toEqual(expected);
    expect((await parse(new Blob([alternative]))).alternatives).toEqual(expected);
  });

  it('preserves UTF-8 and Big5 decoded Chinese from independently encoded parts', async () => {
    const raw = multipart('alternative', 'versions', [
      part('text/plain;\r\n\tcharset="UTF-8"', '=E8=AB=8B=E9=96=B1=\r\n=E8=AE=80', [
        'Content-Transfer-Encoding: quoted-printable', 'Content-Disposition: inline',
      ]),
      part('text/html; charset=big5', Buffer.concat([
        Buffer.from('<p>'), Buffer.from([0xa4, 0xa4, 0xa4, 0xe5]), Buffer.from('</p>'),
      ]).toString('base64'), ['Content-Transfer-Encoding: BASE64']),
    ]);
    expect((await parse(raw)).alternatives).toEqual({ plain: '請閱讀', html: '<p>中文</p>' });
  });

  it('recognizes complete delimiter lines with transport padding', async () => {
    const padded = alternative.replaceAll('--versions\r\n', '--versions \t\r\n')
      .replace('--versions--', '--versions-- \t');
    expect((await parse(padded)).alternatives).toEqual(expected);
    expect((await parse(padded.replaceAll(CRLF, '\n'))).alternatives).toEqual(expected);
    expect((await parse(padded.replace('Original plain text.', 'Original plain text.\r\n--versions-x')))
      .alternatives).toEqual({ ...expected, plain: 'Original plain text.\n--versions-x' });
  });

  it('ignores a single body, unrelated mixed variants, attachments, and forwarded alternatives', async () => {
    expect((await parse(html)).alternatives).toBeUndefined();
    expect((await parse(multipart('mixed', 'outer', [plain, html]))).alternatives).toBeUndefined();
    const attached = alternative.replace(CRLF + CRLF, CRLF + 'Content-Disposition: attachment' + CRLF + CRLF);
    expect((await parse(multipart('mixed', 'outer', [plain, attached]))).alternatives).toBeUndefined();
    expect((await parse(multipart('mixed', 'outer', [plain, part('message/rfc822', alternative)])))
      .alternatives).toBeUndefined();
  });

  it('rejects an attachment, a filename, or an unsupported wrapper as a body alternative', async () => {
    for (const attachment of [
      part('text/html', '<p>Other</p>', ['Content-Disposition: attachment']),
      part('text/html; name=body.html', '<p>Other</p>'),
      part('text/html', '<p>Other</p>', ["Content-Disposition: inline; filename*=utf-8''body.html"]),
    ]) {
      expect((await parse(multipart('alternative', 'versions', [plain, attachment]))).alternatives)
        .toBe('unavailable');
    }
    expect((await parse(multipart('related', 'outer', [alternative]))).alternatives).toBe('unavailable');
  });

  it('requires the group and every enclosing delimiter to close', async () => {
    for (const raw of [
      alternative.replace('--versions--', '--versions--wrong'),
      alternative.replace('--versions--', '--versions--\r\r\n'),
      alternative.replace(/\r\n--versions--$/, ''),
      multipart('mixed', 'outer', [alternative]).replace(/\r\n--outer--$/, ''),
    ]) {
      const result = await parse(raw);
      expect(result.text).toContain(expected.plain);
      expect(result.alternatives).toBe('unavailable');
    }
  });

  it('requires an actual opening line for each sibling', async () => {
    const raw = alternative.replace('--versions\r\n', ' --versions\r\n');
    expect((await parse(raw)).alternatives).toBe('unavailable');
  });

  it('rejects duplicate groups, sibling types, and ambiguous boundary declarations', async () => {
    for (const raw of [
      multipart('mixed', 'outer', [alternative, alternative]),
      multipart('alternative', 'versions', [plain, plain, html]),
      alternative.replace('boundary="versions"', 'boundary=versions; boundary=x'),
      alternative.replace('boundary="versions"', 'boundary=versions; boundary*0=x'),
      alternative.replace('boundary="versions"', 'boundary=versions\r\nContent-Type: multipart/alternative; boundary=x'),
    ]) {
      expect((await parse(raw)).alternatives).toBe('unavailable');
    }
  });

  it.each([
    ['text/plain; charset=unknown-charset', '8bit', 'Unknown charset.'],
    ['text/plain; charset=utf-8', 'base64', '/w=='],
    ['text/plain; charset=utf-8', 'base64', 'YQ'],
    ['text/plain; charset=utf-8', 'base64', 'YR=='],
    ['text/plain; charset=utf-8', 'base64', 'Y!Q=='],
    ['text/plain; charset=utf-8', 'base64', 'YQ== Yg=='],
    ['text/plain; charset=utf-8', 'quoted-printable', 'body=ZZ'],
    ['text/plain; charset=utf-8', 'quoted-printable', 'body='],
    ['text/plain; charset=utf-8', 'x-uuencode', 'Unsupported encoding.'],
  ])('rejects unserializable text %s, %s, %s', async (type, encoding, body) => {
    const raw = multipart('alternative', 'versions', [part(type, body, ['Content-Transfer-Encoding: ' + encoding]), html]);
    expect((await parse(raw)).alternatives).toBe('unavailable');
  });

  it('reports a capped expected pair and leaves capped attachment-only mail alone', async () => {
    expect((await parse(alternative, true)).alternatives).toBe('unavailable');
    const long = multipart('alternative', 'versions', [plain, part('text/html', 'x'.repeat(256 * 1024))]);
    expect((await parse(long)).alternatives).toBe('unavailable');
    expect((await parse(multipart('mixed', 'outer', [long]).slice(0, 256 * 1024), true)).alternatives)
      .toBe('unavailable');
    const attached = multipart('mixed', 'outer', [plain, part('application/octet-stream', 'x'.repeat(256 * 1024))]);
    expect((await parse(attached)).alternatives).toBeUndefined();
  });

  it('retains bounded stream bytes for alternative comparison', async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(alternative));
        controller.close();
      },
    });
    expect((await parse(stream)).alternatives).toMatchObject({ plain: expect.any(String), html: expect.any(String) });
  });
});
