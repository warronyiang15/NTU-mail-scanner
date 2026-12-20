import { describe, expect, it } from 'vitest';
import { inspectHtml } from '../src/core/parse/html';
import { MAX_HTML_URL_LENGTH } from '../src/core/parse/html-limits';
import { classifyTarget } from '../src/core/util/target';

describe('classifyTarget', () => {
  it('keeps the decoded attribute value and validates the trimmed destination', () => {
    const original = ' \n hTtPs://USER:PRIVATE@ExAmPlE.TEST.:8443/p?x=1&y=2#secret \t';
    const html = `<a href="${original.replace('&', '&amp;')}">example</a>`;
    expect(inspectHtml(html).anchors[0]).toMatchObject({ href: original, host: 'example.test' });
    expect(classifyTarget(original)).toEqual({
      action: 'pass',
      reason: 'https',
      original,
      scheme: 'https',
      host: 'example.test',
      destination: 'https://USER:PRIVATE@example.test.:8443/p?x=1&y=2#secret',
    });
  });

  it('interprets scheme-relative URLs as HTTPS and displays ASCII hostnames', () => {
    expect(classifyTarget('//Bücher.example./path')).toMatchObject({
      action: 'pass',
      reason: 'https',
      scheme: 'https',
      host: 'xn--bcher-kva.example',
      destination: 'https://xn--bcher-kva.example./path',
    });
  });

  it('requires confirmation for HTTP', () => {
    expect(classifyTarget('HtTp://EXAMPLE.TEST/')).toMatchObject({
      action: 'confirm', reason: 'insecure-http', scheme: 'http', host: 'example.test',
      destination: 'http://example.test/',
    });
  });

  it.each([
    [' #footnote ', 'fragment', ''],
    ['MAILTO:student@example.test?subject=example', 'mailto', 'mailto'],
    ['mailto:?subject=example', 'mailto', 'mailto'],
    ['TEL:+1-555-0100;ext=1', 'tel', 'tel'],
  ])('keeps %s with ordinary native handling', (raw, reason, scheme) => {
    expect(classifyTarget(raw)).toEqual({ action: 'pass', reason, original: raw, scheme, host: '' });
  });

  it.each([
    ['ZoomMTG://meeting.example.test/join', 'zoommtg'],
    ['MsTeams://meeting.example.test/join', 'msteams'],
  ])('requires a separate explicit action for %s', (raw, scheme) => {
    expect(classifyTarget(raw)).toEqual({
      action: 'confirm', reason: 'external-app', scheme, original: raw, host: '', destination: new URL(raw).href,
    });
  });

  it('uses one round of attribute entity decoding', () => {
    const html = '<a href="Jav&#x61;Script&colon;">first</a><a href="Javascript&amp;colon;">second</a>';
    const [first, second] = inspectHtml(html).anchors;
    expect(first?.href).toBe('JavaScript:');
    expect(classifyTarget(first!.href)).toMatchObject({ action: 'block', reason: 'script-scheme' });
    expect(second?.href).toBe('Javascript&colon;');
    expect(classifyTarget(second!.href)).toMatchObject({ action: 'invalid', reason: 'relative' });
  });

  it.each([
    ['vbscript:', 'script-scheme'],
    ['data:text/plain,hello', 'unsafe-scheme'],
    ['file:///example', 'unsafe-scheme'],
    ['blob:https://example.test/id', 'unsafe-scheme'],
    ['about:blank', 'unsafe-scheme'],
    ['Chrome://settings', 'unsafe-scheme'],
    ['chrome-extension://example/index.html', 'unsafe-scheme'],
    ['view-source:https://example.test/', 'unsafe-scheme'],
  ])('blocks %s without an approval destination', (raw, reason) => {
    const decision = classifyTarget(raw);
    expect(decision).toMatchObject({ action: 'block', reason, original: raw, host: '' });
    expect(decision).not.toHaveProperty('destination');
  });

  it.each([
    ['msteamsx://example.test/join', 'unknown-scheme'],
    ['ftp://example.test/', 'unknown-scheme'],
    ['/mail?part=1', 'relative'],
    ['example.test/path', 'relative'],
    ['%6Aavascript:example', 'relative'],
    ['https:example.test', 'malformed'],
    ['https://', 'malformed'],
    ['///example.test/', 'malformed'],
    ['https://[2001:db8::', 'malformed'],
    ['https://example.test\\@different.test', 'malformed'],
    ['mailto://example.test/user', 'malformed'],
    ['tel:', 'malformed'],
    ['zoommtg://', 'malformed'],
    ['', 'malformed'],
    ['java\tscript:example', 'control-characters'],
    ['https://exa\r\nmple.test/', 'control-characters'],
    ['https://example.test/\u0000', 'control-characters'],
    ['https://example.test/\u202e', 'control-characters'],
    ['\ufeffhttps://example.test/', 'control-characters'],
  ])('rejects %s', (raw, reason) => {
    expect(classifyTarget(raw)).toMatchObject({
      action: 'invalid', reason, original: raw,
    });
  });

  it('rejects targets past the bound without truncating them into usable URLs', () => {
    const lastAllowed = 'https://example.test/'.padEnd(MAX_HTML_URL_LENGTH, 'x');
    expect(classifyTarget(lastAllowed)).toMatchObject({ action: 'pass', destination: lastAllowed });
    const original = lastAllowed + 'x';
    expect(classifyTarget(original)).toEqual({ action: 'invalid', reason: 'too-long', original, scheme: '', host: '' });
  });
});
