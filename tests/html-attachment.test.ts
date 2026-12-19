import { expect, it, vi } from 'vitest';
import {
  hasHtmlPrefix, HTML_PREFIX_BYTES, inspectHtmlAttachment, MAX_HTML_ATTACHMENT_BYTES,
} from '../src/core/util/html-attachment';

const encoder = new TextEncoder();
const construction = '<script>function sample() { return new /* example */ Blob([]); }</script>';
const download = '<a download href="#fixture">example</a>';
const combined = construction + download;
const binaryData = 'data:application/octet-stream;base64,' + 'A'.repeat(16);
const binaryDownload = `<a download href="${binaryData}">example</a>`;
const inspect = (html: string, declared = true, charset?: string) =>
  inspectHtmlAttachment(encoder.encode(html), declared, charset);

it.each([
  '<!doctype html><html><body>Static document</body></html>',
  download,
  '<script>function note() { return 1; }</script>' + download,
  binaryDownload,
  '<script type="text/plain">sample</script>' + binaryDownload,
  '<script>/* static example */</script>' + binaryDownload,
  construction,
  '&lt;script&gt;new Blob([])&lt;/script&gt;' + download,
  '<pre>new Blob([])</pre>' + download,
  '<!-- ' + construction + ' -->' + download,
  '<script>// new Blob([])\n/* new File([]) */\n<!-- new Blob([])\n</script>' + download,
  '<script>const example = "new Blob([])"; const regex = /new Blob()/;</script>' + download,
  '<script>const example = `new Blob([])`;</script>' + download,
  '<script type="application/json">new Blob([])</script>' + download,
  '<script nomodule>new Blob([])</script>' + download,
  '<script src="#external">new Blob([])</script>' + download,
  '<div data-onclick="new Blob([])"></div>' + download,
  '<template>' + construction + '</template>' + download,
  '<noscript>' + combined + '</noscript>',
  '<textarea>' + combined + '</textarea>',
  '<iframe>' + combined + '</iframe>',
  construction + '<!-- ' + download + ' -->',
  construction + '<a download>placeholder</a>',
  construction + '<script>const marker = "a.download = x";</script>',
  construction + '<script>function example(a) { return a.download === "example"; }</script>',
])('keeps an attachment with fewer than three active indicator families at baseline: %s', html => {
  expect(inspect(html)).toEqual({ candidate: true, suspicious: false, status: 'complete' });
});

it.each([
  combined,
  '<button onclick="function sample(){return new Blob([])}">Example</button>' + download,
  construction + "<script>function note(a) { a.download = 'example'; }</script>",
  construction + "<script>function note(a) { a.setAttribute('download', 'example'); }</script>",
  `<script type="module">const example = "${binaryData}";</script>` + download,
  '<script>function note() { return 1; }</script>' + binaryDownload,
])('combines markers in one attachment as inert text: %s', html => {
  expect(inspect(html)).toEqual({ candidate: true, suspicious: true, status: 'complete' });
});

it('keeps construction and download state local to each attachment', () => {
  expect(inspect(construction).suspicious).toBe(false);
  expect(inspect(download).suspicious).toBe(false);
});

it('bounds malformed literals and preserves whole tokens around astral characters', () => {
  for (const unfinished of ['"quoted', "'quoted", '/* comment']) {
    expect(inspect('<script>' + unfinished + ' new Blob([])</script>' + download))
      .toEqual({ candidate: true, suspicious: false, status: 'incomplete' });
  }
  const malformed = '<script>const example = /[' + '𐐀/['.repeat(10000) + '</script>' + download;
  expect(inspect(malformed)).toEqual({ candidate: true, suspicious: false, status: 'incomplete' });
  expect(inspect('<script>const example = "' + '😀'.repeat(10000) + '";</script>' + combined).suspicious).toBe(true);
  expect(inspect('<script>const 𐐀new = 1; function example() { 𐐀new Blob([]); }</script>' + download).suspicious).toBe(false);
});

it('recognizes renamed HTML prefixes and ignores a tag embedded later in binary data', () => {
  const renamed = '\ufeff  <!-- note -->\r\n<!DOCTYPE HTML>' + combined;
  expect(inspect(renamed, false)).toEqual({ candidate: true, suspicious: true, status: 'complete' });
  expect(hasHtmlPrefix(encoder.encode('<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml">'))).toBe(true);
  expect(hasHtmlPrefix(encoder.encode('<htmlish>'))).toBe(false);
  expect(hasHtmlPrefix(encoder.encode(' '.repeat(HTML_PREFIX_BYTES) + '<html>'))).toBe(false);
  expect(inspect('GIF89a<html>' + combined, false).candidate).toBe(false);
});

it('reports missing and unknown charset evidence', () => {
  expect(inspectHtmlAttachment(null, true)).toEqual({ candidate: true, suspicious: false, status: 'incomplete' });
  expect(inspect(combined, true, 'unknown-charset')).toEqual({ candidate: true, suspicious: false, status: 'unsupported' });
  expect(inspect('<meta charset="unknown-charset">' + combined).status).toBe('unsupported');
  expect(inspect('<!-- <meta charset="unknown-charset"> -->' + combined).status).toBe('complete');
  expect(inspect(download + '<script>new Blob([])').status).toBe('incomplete');
});

it('reads supported explicit charsets, early meta charsets and BOMs from the supplied view', () => {
  const latin = new Uint8Array([...encoder.encode('<meta charset="windows-1252">'), 0xe9, ...encoder.encode(combined)]);
  expect(inspectHtmlAttachment(latin, true)).toEqual({ candidate: true, suspicious: true, status: 'complete' });
  expect(inspectHtmlAttachment(latin, true, 'windows-1252').status).toBe('complete');
  expect(inspectHtmlAttachment(latin, true, 'utf-8')).toEqual({ candidate: true, suspicious: true, status: 'incomplete' });
  const utf16 = new Uint8Array([0, 0xff, 0xfe, ...[...'<html>' + combined].flatMap(char => [char.charCodeAt(0), 0])]);
  expect(inspectHtmlAttachment(utf16.subarray(3), false, 'utf-16le').suspicious).toBe(true);
  expect(inspectHtmlAttachment(utf16.subarray(1), false, 'unknown-charset')).toEqual({
    candidate: true, suspicious: true, status: 'complete',
  });
});

it('keeps earlier evidence but never scans for a marker beyond 64 KiB', () => {
  const padding = ' '.repeat(MAX_HTML_ATTACHMENT_BYTES);
  expect(inspect(construction + padding + download)).toEqual({ candidate: true, suspicious: false, status: 'limit' });
  expect(inspect(combined + padding)).toEqual({ candidate: true, suspicious: true, status: 'limit' });
  expect(inspect('<div>'.repeat(1000) + combined)).toEqual({ candidate: true, suspicious: false, status: 'limit' });
});

it('leaves the attachment bytes and side effect APIs untouched', () => {
  const input = encoder.encode(combined);
  const saved = input.slice();
  const spies = [vi.spyOn(globalThis, 'eval'), vi.spyOn(globalThis, 'fetch'),
    vi.spyOn(globalThis, 'atob'), vi.spyOn(URL, 'createObjectURL')];
  try {
    expect(inspectHtmlAttachment(input, true).suspicious).toBe(true);
    expect(input).toEqual(saved);
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  } finally {
    for (const spy of spies) spy.mockRestore();
  }
});
