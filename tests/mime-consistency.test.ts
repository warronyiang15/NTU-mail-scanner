import { describe, expect, it } from 'vitest';
import { analyzeMailDetailed, scanMail } from '../src/core/engine';
import { parseEml } from '../src/core/parse/mime';
import { buildPreview } from '../src/core/preview';
import { loadFixture, TEST_CONFIG } from './helpers';

const DESTINATION = 'content.mime-destination';
const REQUEST = 'content.mime-request';
const parse = (source: string, sourceCapped = false) =>
  parseEml(new TextEncoder().encode(source), TEST_CONFIG, { sourceCapped });
const fixture = (name: string) => parseEml(loadFixture('mime/' + name + '.eml'), TEST_CONFIG);
const pair = (plain: string, html: string) => [
  'Content-Type: multipart/alternative; boundary=alt', '',
  '--alt', 'Content-Type: text/plain; charset=utf-8', '', plain,
  '--alt', 'Content-Type: text/html; charset=utf-8', '', html, '--alt--', '',
].join('\r\n');
const anchor = (host: string, label = 'View report') => '<a href="https://' + host + '">' + label + '</a>';
const findings = (mail: Awaited<ReturnType<typeof parse>>) =>
  analyzeMailDetailed(mail).verdict.signals.filter(s => s.id.startsWith('content.mime-'));

describe('MIME destination comparison', () => {
  it('scores once with only the two hosts as evidence and no cached excerpts', async () => {
    const mail = await fixture('destination');
    const result = analyzeMailDetailed(mail);
    expect(result.coverage).toEqual([]);
    expect(result.verdict.score).toBe(3);
    expect(findings(mail)).toEqual([expect.objectContaining({
      id: DESTINATION, points: 3, category: 'content', evidence: '純文字 reports.example.test，HTML other.test',
    })]);
    expect(JSON.stringify(result)).not.toMatch(/ref=sample|View report|href=/);
    expect(buildPreview(mail, false, result)).toMatchObject({
      mimeConflict: true, text: expect.stringContaining('reports.example.test'), alternateText: 'View report',
    });
  });

  it('does not double count an exact display mismatch even when both excerpts look identical', async () => {
    const url = 'https://one.test';
    const mail = await parse(pair(url, anchor('two.test', url)));
    const result = analyzeMailDetailed(mail);
    expect(result.verdict.signals).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: 'link.display-mismatch', points: 3 }),
      expect.objectContaining({ id: DESTINATION, points: 0 }),
    ]));
    expect(result.verdict.score).toBe(3);
    expect(buildPreview(mail, false, result)).toMatchObject({ mimeConflict: true, text: url, alternateText: url });
  });

  it('does not suppress a distinct host pair or an unrelated mismatch', async () => {
    const mail = await parse(pair('https://one.test', anchor('two.test', 'https://sub.one.test')));
    expect(analyzeMailDetailed(mail).verdict.score).toBe(6);
    expect(findings(mail)[0]?.points).toBe(3);
  });

  it('uses the public suffix list, including private suffixes', async () => {
    expect(findings(await fixture('ordinary'))).toEqual([]);
    expect(findings(await parse(pair('https://a.shop.com.tw', anchor('b.shop.com.tw'))))).toEqual([]);
    expect(findings(await parse(pair('https://a.github.io', anchor('b.github.io'))))[0]?.id).toBe(DESTINATION);
  });

  it.each([
    ['https://one.test', '<img src="https://two.test/pixel">https://two.test'],
    ['https://one.test', anchor('one.test') + anchor('two.test', 'News')],
    ['News: https://one.test\nMore: https://two.test', anchor('third.test', 'Other action')],
    ['Unsubscribe: https://one.test', anchor('two.test', 'Unsubscribe')],
    ['https://one.test', '<footer>' + anchor('two.test', 'More news') + '</footer>'],
    ['No link', anchor('two.test')],
    ['https://one.test', '<a href="mailto:mail@other.test">Mail</a>'],
    ['https://one.test', '<div hidden>' + anchor('two.test') + '</div>'],
  ])('ignores missing, unrelated or non-navigation links in %s / %s', async (plain, html) => {
    expect(findings(await parse(pair(plain, html)))).toEqual([]);
  });

  it('requires an unambiguous shared label to match one action among several', async () => {
    const plain = 'View report: https://one.test\nNews: https://news.test';
    const html = anchor('two.test', 'VIEW  REPORT') + anchor('news.test', 'News');
    expect(findings(await parse(pair(plain, html)))[0]?.id).toBe(DESTINATION);
    expect(findings(await parse(pair(plain, html + anchor('one.test'))))).toEqual([]);
  });

  it('skips incomplete link sets and respects the link toggle independently of text comparison', async () => {
    const overflow = await parse(pair('https://a.test '.repeat(513), anchor('b.test')));
    expect(findings(overflow)).toEqual([]);
    expect(analyzeMailDetailed(overflow).coverage).toContain('mime-unavailable');
    const mail = await parse(pair('https://a.test', anchor('b.test') + ' Enter your password'));
    const result = scanMail(mail, { linkScan: false, attachmentScan: true });
    expect(result.verdict.signals.map(s => s.id)).toEqual(['auth.no-gateway-result', REQUEST]);
    expect(buildPreview(mail, false, result).hosts).toEqual([]);
  });
});

describe('MIME sensitive requests', () => {
  it('shows both original excerpts without scoring an HTML-only request', async () => {
    const mail = await fixture('request');
    expect(findings(mail)).toEqual([expect.objectContaining({ id: REQUEST, title: expect.stringContaining('HTML'), points: 0 })]);
    const result = analyzeMailDetailed(mail);
    expect(result.verdict.score).toBe(0);
    expect(buildPreview(mail, false, result)).toMatchObject({
      text: '本週課程已更新。', alternateText: expect.stringContaining('請輸入您的驗證碼'), mimeConflict: true,
    });
  });

  it('handles encoded Chinese siblings in a mixed container and ignores an unrelated part', async () => {
    const encoded = Buffer.from('請提供您的密碼').toString('base64');
    const body = pair(encoded, '<p>一般通知</p>').replace('charset=utf-8', 'charset=utf-8\r\nContent-Transfer-Encoding: base64');
    const mail = await parse('Content-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\n' + body +
      '--m\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=notice.txt\r\n\r\nextra\r\n--m--\r\n');
    expect(findings(mail)[0]).toMatchObject({ id: REQUEST, title: expect.stringContaining('純文字'), points: 0 });
  });

  it.each([
    ['Enter your verification code', 'Enter&nbsp;your <b>verification</b> code'],
    ['News', 'Never share your password. 請勿提供您的驗證碼。'],
    ['News', '<style>Enter your password</style><div style="display:none">請輸入密碼</div>'],
    ['Password reset', '<b>Account update</b> ' + 'Longer text '.repeat(100)],
  ])('ignores presentation, negation and general wording for %s', async (plain, html) => {
    expect(findings(await parse(pair(plain, html)))).toEqual([]);
  });

  it('matches explicit normalized requests in either version', async () => {
    expect(findings(await parse(pair('Please SEND your verification code', 'News')))[0]?.id).toBe(REQUEST);
    expect(findings(await parse(pair('News', 'Ｅｎｔｅｒ your pass&#x200b;word')))[0]?.id).toBe(REQUEST);
  });
});

describe('MIME coverage', () => {
  it('does not infer a pair from generated fallback text, attached parts, a forwarded message or the DOM', async () => {
    const clash = pair('https://one.test', anchor('two.test') + ' Enter your password');
    const single = await parse('Content-Type: text/html\r\n\r\n' + anchor('two.test', 'https://one.test'));
    expect(single.text).toContain('one.test');
    expect(single.alternatives).toBeUndefined();
    expect(analyzeMailDetailed(single).coverage).toEqual([]);
    expect(findings(single)).toEqual([]);
    expect(findings(await parse(clash.replace('text/html;', 'text/html; name=body.html;')))).toEqual([]);
    expect(findings(await parse('Content-Type: message/rfc822\r\n\r\n' + clash))).toEqual([]);
    expect(findings({ ...await parse(clash), source: 'dom' })).toEqual([]);
  });

  it('reports an unverifiable pair without scoring on missing boundaries or a capped 256 KiB source', async () => {
    const cap = 256 * 1024;
    const cut = pair('https://one.test', anchor('two.test') + ' Enter your password' + ' '.repeat(cap)).slice(0, cap);
    for (const mail of [await fixture('incomplete'), await parse(cut, true)]) {
      const result = analyzeMailDetailed(mail);
      expect(result.coverage).toContain('mime-unavailable');
      expect(findings(mail)).toEqual([]);
      expect(buildPreview(mail, false, result)).toMatchObject({ partial: true });
    }
  });
});
