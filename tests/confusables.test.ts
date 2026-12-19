import { describe, expect, it } from 'vitest';
import { DEFAULT_POLICY } from '../src/core/config';
import { scanMail } from '../src/core/engine';
import { createMail, toAddress } from '../src/core/parse/mail';
import { extractLinks } from '../src/core/parse/html';
import { buildPreview } from '../src/core/preview';
import { inspectDomain, labelRisk, skeleton } from '../src/core/util/confusables';

const host = (name: string) => new URL('https://' + name).hostname;
function scan(name: string, text = '閱讀') {
  const href = 'https://' + name + '/private?token=secret';
  const mail = createMail({ source: 'eml', links: [{ href, text, host: 'ignored.test' }] });
  return scanMail(mail, DEFAULT_POLICY);
}

describe('UTS #39 comparisons', () => {
  it('normalizes, drops ignorables and applies multi-character and whole-script mappings', () => {
    expect(skeleton('m')).toBe('rn');
    expect(skeleton('m\u200b')).toBe(skeleton('rn'));
    expect(skeleton('é')).toBe(skeleton('e\u0301'));
    expect(skeleton('ѕсоре')).toBe(skeleton('scope'));
    expect(labelRisk('ѕсоре')).toBe('whole');
    expect(labelRisk('scοpe')).toBe('mixed');
    expect(labelRisk('scope')).toBeNull();
  });

  it.each([
    ['аmazon.com', 'amazon.com'], ['login.amazοn.com', 'amazon.com'],
    ['аррӏе.com', 'apple.com'], ['arnazon.com', 'amazon.com'],
    ['ntս.edu.tw', 'ntu.edu.tw'], ['support.amazοn.co.jp', 'amazon.co.jp'],
    ['login.ntu.еdu.tw', 'ntu.edu.tw'],
  ])('compares %s to a local reference using the actual ASCII destination', (name, reference) => {
    const result = scan(name);
    expect(result.domains).toEqual([{ host: host(name), reference }]);
    expect(result.verdict.signals.map(s => s.id)).toEqual(['link.confusable-domain']);
    expect(result.verdict.score).toBe(5);
    expect(scan(host(name)).verdict).toEqual(result.verdict);
    expect(JSON.stringify(result)).not.toMatch(/secret|private/);
  });

  it.each(['ѕсоре.test', 'scοpe.example', 'tеam.ordinary.example', 'раураӏ.unknown.test'])(
    'reviews a previously unseen label without guessing the owner of %s', name => {
      const href = 'https://' + name;
      const result = scanMail(createMail({ source: 'eml', links: [{ href, text: 'Go', host: '' }],
        from: toAddress('Example', 'test@other.test') }), DEFAULT_POLICY);
      expect(result.domains).toEqual([{ host: host(name) }]);
      expect(result.verdict.score).toBe(0);
      expect(result.verdict.signals.map(s => s.id)).toEqual(['link.confusable-label']);
    },
  );

  it.each([
    ['臺灣大學.tw', '大學'], ['例え.テスト', '詳細'], ['日本語カタカナ.jp', '日本語'],
    ['한국어.kr', 'Korea'], ['مثال.إختبار', 'Arabic'], ['בדיקה.example', 'Hebrew'],
    ['bücher.de', 'xn--bcher-kva.de'], ['xn--bcher-kva.de', 'bücher.de'],
    ['amazon.com', 'amazon.com'], ['www.ntu.edu.tw', 'https://my.ntu.edu.tw/'],
    ['example.org', 'Example'], ['amazon.com.example.org', 'Go'],
  ])('avoids false positives on %s', (name, text) => {
    const result = scan(name, text);
    expect(result.domains).toEqual([]);
    expect(result.verdict.signals).toEqual([]);
    expect(result.coverage).toEqual([]);
  });

  it('respects private suffixes and compares new same-script domains against visible text', () => {
    const result = scan('news.tearn.github.io', 'team.github.io');
    expect(result.domains).toEqual([{ host: 'news.tearn.github.io', reference: 'team.github.io' }]);
    expect(result.verdict.signals.map(s => s.id)).toEqual(['link.confusable-domain', 'link.display-mismatch']);
    expect(scan('tearn.test', 'team.example').domains).toEqual([]);
    expect(scan('tearn.test', 'https://other.test/team.test').domains).toEqual([]);
    expect(scan('tearn.example.org', 'team.example.org').domains).toEqual([
      { host: 'tearn.example.org', reference: 'team.example.org' },
    ]);
  });

  it('keeps per-host preview details, one score per ID and no link results when disabled', () => {
    const html = '<a href="https://scοpe.test/path?token=private">scope.test</a>' +
      '<area alt="team.example" href="https://tearn.example/">' +
      '<a href="https://user:password@benign.example/аmazon.com">Read</a>';
    const mail = createMail({ source: 'eml', html, links: extractLinks(html, '') });
    const result = scanMail(mail, DEFAULT_POLICY);
    const preview = buildPreview(mail, false, result);
    expect(preview.domains).toEqual([
      { host: host('scοpe.test'), reference: 'scope.test' },
      { host: 'tearn.example', reference: 'team.example' },
    ]);
    expect(JSON.stringify(preview.domains)).not.toMatch(/private|token|password|user/);
    expect(result.verdict.signals.filter(s => s.id === 'link.confusable-domain')).toHaveLength(1);
    const off = scanMail(mail, { ...DEFAULT_POLICY, linkScan: false });
    expect(off.domains).toEqual([]);
    expect(buildPreview(mail, false, off).domains).toBeUndefined();
    expect(off.verdict.signals.filter(s => s.category === 'link')).toEqual([]);
  });

  it('excludes IPs and rejects malformed names or input beyond budget', () => {
    expect(inspectDomain('192.0.2.1')).toBeNull();
    expect(inspectDomain('[2001:db8::1]')).toBeNull();
    expect(inspectDomain('xn--a.test')).toBe('invalid');
    expect(inspectDomain('a..example')).toBe('invalid');
    expect(scan('a'.repeat(64) + '.test').coverage).toContain('analysis-limit');
    expect(scan('ordinary.test', 'x'.repeat(4097)).coverage).toContain('analysis-limit');
  });
});
