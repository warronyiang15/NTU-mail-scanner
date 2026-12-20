import { describe, expect, it } from 'vitest';
import { checkActiveHtml } from '../src/core/checks/active-html';
import { checkLinks, hasLinkAnalysisLimit, isBlockedLinkHost } from '../src/core/checks/links';
import { analyzeMail } from '../src/core/engine';
import { extractLinks } from '../src/core/parse/html';
import { MAX_HTML_EVIDENCE_LENGTH, MAX_HTML_ITEMS, MAX_HTML_URL_LENGTH } from '../src/core/parse/html-limits';
import { createMail, toAddress } from '../src/core/parse/mail';
import { parseEml } from '../src/core/parse/mime';
import type { Config, Link } from '../src/core/types';
import { loadFixture, TEST_CONFIG } from './helpers';

const link = (href: string, text = href): Link => ({ href, text, host: 'unused.example' });
const sender = toAddress('Support', 'support@bank-one.com.tw');
const check = (links: Link[], from = sender, config: Config = TEST_CONFIG) =>
  checkLinks(createMail({ links, from }), { config });
const scores = (signals: ReturnType<typeof check>) =>
  Object.fromEntries(signals.map(({ id, points }) => [id, points]));

describe('HTTP(S) link findings', () => {
  it('detects download attributes in the raw source without exposing a filename', () => {
    const links = extractLinks('<a href="https://news.example/">Info</a><a href="https://news.example/" download="secret.msi">Info</a>', '');
    const signals = check(links);
    expect(scores(signals)).toEqual({ 'link.risky-download': 0 });
    expect(JSON.stringify(signals)).not.toContain('secret');
  });

  it('distinguishes .com.tw organizations and compares normalized hostnames', () => {
    const signals = check([link('//WWW.BANK-TWO.COM.TW./?private=value', ' LOGIN.BANK-ONE.COM.TW. ')]);
    expect(scores(signals)).toEqual({ 'link.display-mismatch': 3, 'link.sender-mismatch': 1 });
    expect(signals[0]?.evidence).toBe('顯示 login.bank-one.com.tw，實際前往 www.bank-two.com.tw');
  });

  it('accepts sibling NTU hosts, generic labels and normal cross-domain links', () => {
    expect(check([
      link('https://www.cc.ntu.edu.tw/', 'https://my.ntu.edu.tw'),
      link('https://school.example/meeting', '登入'),
      link('https://school.example/meeting', '請前往 https://my.ntu.edu.tw'),
      link('https://school.example/meeting', 'user@ntu.edu.tw'),
      link('https://long-hyphenated-scholarly-portal.example/overview'),
    ])).toEqual([]);
  });

  it.each(['ntu.edu.tw.fraud.example', 'ntu-edu.tw', 'ntu-eud.tw'])('finds the lookalike %s', host => {
    expect(scores(check([link(`https://${host}/`)]))).toEqual({
      'link.ntu-lookalike': 5, 'link.sender-mismatch': 1,
    });
  });

  it('uses the lower keyword score when the hostname only contains the NTU keyword', () => {
    expect(scores(check([link('https://ntu-verify.example.org/'), link('https://www.ntu.edu.sg/')]))).toEqual({
      'link.ntu-keyword': 2, 'link.sender-mismatch': 1,
    });
  });

  it.each(['192.0.2.1', '[2001:db8::1]'])('detects the literal IP address %s', host => {
    expect(check([link(`https://${host}/`)])).toContainEqual(expect.objectContaining({
      id: 'link.ip-host', points: 2, evidence: host,
    }));
  });

  it('evaluates different labels for a repeated URL and emits each ID once', () => {
    const href = 'https://bit.ly/example';
    const candidates = [link(href, '登入'), link(href, 'my.ntu.edu.tw'), link(href, 'my.ntu.edu.tw'),
      link('https://short.tinyurl.com/another', 'www.cc.ntu.edu.tw')];
    const signals = check(candidates);
    expect(scores(signals)).toEqual({ 'link.display-mismatch': 3, 'link.shortener': 1, 'link.sender-mismatch': 1 });
    expect(signals).toHaveLength(3);
  });

  it('skips the sender mismatch for known trackers and links with no other HTTP(S) signal', () => {
    expect(scores(check([
      link('https://click.sng.link/track', 'my.ntu.edu.tw'),
      link('https://normal.example/'),
      link('http://other.example/'),
    ]))).toEqual({ 'link.display-mismatch': 3, 'link.insecure-http': 0 });
  });

  it('keeps strong signals for trusted hosts and gives the block list precedence', () => {
    const allow = { ...TEST_CONFIG, userAllowDomains: [' BIT.LY. ', 'NTU-EDU.TW.'] };
    const shortener = link('https://track.bit.ly./example', 'my.ntu.edu.tw');
    expect(scores(check([shortener, link('https://ntu-edu.tw/')], sender, allow))).toEqual({
      'link.display-mismatch': 3, 'link.ntu-lookalike': 5,
    });
    const block = { ...allow, userBlockDomains: [' BIT.LY. '] };
    expect(isBlockedLinkHost('TRACK.BIT.LY.', block)).toBe(true);
    expect(isBlockedLinkHost('notbit.ly', block)).toBe(false);
    expect(scores(check([shortener], sender, block))).toEqual({
      'link.display-mismatch': 3, 'link.user-blocked': 5, 'link.shortener': 1, 'link.sender-mismatch': 1,
    });
  });

  it('keeps bounded, host-only evidence even when labels and destinations contain secrets', () => {
    const prefix = `${'a'.repeat(60)}.${'b'.repeat(60)}.${'c'.repeat(60)}`;
    const shown = `https://other:SHOW_PASSWORD@${prefix}.bank-one.com.tw/?x=SHOW_VALUE#SHOW_FRAGMENT`;
    const href = `http://target:TARGET_PASSWORD@${prefix}.bank-two.com.tw/?x=TARGET_VALUE#TARGET_FRAGMENT`;
    const signals = check([link(href, shown)]);
    for (const { evidence } of signals) expect(evidence!.length).toBeLessThanOrEqual(MAX_HTML_EVIDENCE_LENGTH);
    expect(signals[0]?.evidence).toMatch(/^顯示 ….*bank-one\.com\.tw，實際前往 ….*bank-two\.com\.tw$/);
    expect(JSON.stringify(signals)).not.toMatch(/PASSWORD|VALUE|FRAGMENT/);
  });

  it('reports direct download, credentials, ports and possible redirect as zero-point signals', () => {
    const href = 'https://USERNAME:PASSWORD@www.bank-two.com.tw:8443/private%2EDOCM?' +
      'next=https%3A%2F%2Fgo.bank-three.com.tw%2FPRIVATE%3Ftoken%3DSECRET';
    const signals = check([link(href), link(href)]);
    expect(scores(signals)).toEqual({
      'link.risky-download': 0, 'link.embedded-credentials': 0,
      'link.nonstandard-port': 0, 'link.possible-redirect': 0,
    });
    expect(signals).toHaveLength(4);
    expect(signals.find(signal => signal.id === 'link.possible-redirect')?.evidence).toBe('go.bank-three.com.tw');
    expect(JSON.stringify(signals)).not.toMatch(/USERNAME|PASSWORD|8443|private|PRIVATE|SECRET/);
  });

  it('keeps checking recognized parameters after a malformed target and inspects only one level', () => {
    const nested = 'https://www.bank-two.com.tw/?url=https%3A%2F%2Fbank-three.com.tw';
    const start = 'https://www.bank-two.com.tw/?url=https://[bad&redirect=';
    expect(check([link(start + encodeURIComponent(nested))])).toEqual([]);
    expect(scores(check([link(start + encodeURIComponent('https://bank-three.com.tw/'))]))).toEqual({
      'link.possible-redirect': 0,
    });
  });
});

describe('protocol findings', () => {
  it('scores unsafe schemes even when their textual host is trusted, and continues past malformed URLs', () => {
    const config = { ...TEST_CONFIG, userAllowDomains: ['example.test'] };
    expect(scores(check([
      link('https://[invalid'), link(''), link('localapp://example.test/id'),
      link('blob:https://example.test/id'), link('file://example.test/example'),
      link('https://192.0.2.1/'),
    ], sender, config))).toEqual({
      'link.unrecognized-target': 0, 'link.unsafe-scheme': 3, 'link.ip-host': 2, 'link.sender-mismatch': 1,
    });
  });

  it('records mail and telephone actions without recipient or number details', () => {
    const signals = check([
      link('mailto:PRIVATE_USER@example.test?subject=SECRET_VALUE'),
      link('tel:+15550100'),
      link('zoommtg://example.test/join?meeting=SECRET_VALUE'),
      link('#footnote'),
    ]);
    expect(scores(signals)).toEqual({ 'link.mailto': 0, 'link.tel': 0, 'link.external-app': 0 });
    expect(signals.map(({ evidence }) => evidence)).toEqual(['mailto', 'tel', 'zoommtg']);
    expect(JSON.stringify(signals)).not.toMatch(/PRIVATE_USER|15550100|SECRET_VALUE|example\.test/);
  });

  it.each(['JavaScript&colon;', 'java&#9;script:', 'vbscript:'])('uses only active HTML for the same script target %s', href => {
    const html = `<a href="${href}">example</a>`.repeat(2);
    const mail = createMail({ source: 'eml', html, links: extractLinks(html, '') });
    const verdict = analyzeMail(mail, TEST_CONFIG, [checkActiveHtml, checkLinks]);
    expect(scores(verdict.signals)).toEqual({ 'content.active-html': 6 });
    expect(verdict.score).toBe(6);
  });

  it('keeps other unsafe targets even if active HTML also applies', () => {
    const html = '<script type="text/plain">example</script><a href="javascript:">example</a>' +
      '<a href="data:text/plain,example">other</a>';
    const mail = createMail({ source: 'eml', html, links: extractLinks(html, '') });
    const verdict = analyzeMail(mail, TEST_CONFIG, [checkActiveHtml, checkLinks]);
    expect(scores(verdict.signals)).toEqual({ 'content.active-html': 6, 'link.unsafe-scheme': 3 });
    expect(verdict.score).toBe(9);
    expect(scores(check([link('javascript:')]))).toEqual({ 'link.unsafe-scheme': 3 });
  });

  it('stops at the link count limit and retains positive findings in bounds', () => {
    const oversize = link('https://example.test/'.padEnd(MAX_HTML_URL_LENGTH + 1, 'a'));
    const observed = [oversize, link('http://example.test/'), ...Array.from({ length: MAX_HTML_ITEMS - 2 },
      () => link('https://normal.example/')), link('file:///example')];
    expect(hasLinkAnalysisLimit([oversize])).toBe(true);
    expect(hasLinkAnalysisLimit(observed)).toBe(true);
    expect(hasLinkAnalysisLimit(observed.slice(1))).toBe(false);
    expect(scores(check(observed))).toEqual({ 'link.unrecognized-target': 0, 'link.insecure-http': 0 });
  });
});

it.each([
  ['gmail-display-name.eml', 'link.display-mismatch'],
  ['lookalike-ntu-edu-tw.eml', 'link.ntu-lookalike'],
])('preserves fixture finding %s / %s', async (name, id) => {
  const mail = await parseEml(loadFixture(name), TEST_CONFIG);
  expect(checkLinks(mail, { config: TEST_CONFIG }).map(signal => signal.id)).toContain(id);
});

it('adds no link findings for the legitimate NTU example fixture', async () => {
  const mail = await parseEml(loadFixture('ntu-cc-legit.eml'), TEST_CONFIG);
  expect(checkLinks(mail, { config: TEST_CONFIG })).toEqual([]);
});
