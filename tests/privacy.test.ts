import { expect, it, vi } from 'vitest';
import { ALL_CHECKS } from '../src/core/checks';
import { checkPrivacy, isPrivacySignal } from '../src/core/checks/privacy';
import { DEFAULT_CONFIG } from '../src/core/config';
import { analyzeMail, scanMail } from '../src/core/engine';
import { inspectHtml } from '../src/core/parse/html';
import { MAX_HTML_ITEMS, MAX_HTML_URL_LENGTH } from '../src/core/parse/html-limits';
import { createMail } from '../src/core/parse/mail';
import { parseEml } from '../src/core/parse/mime';
import { loadFixture } from './helpers';

const url = 'https://images.example/pixel.png';

it.each([
  ['width="1" height="1"', 1],
  ['width="2" height="2"', 1],
  ['width="3" height="3"', 1],
  ['width="2" height="5"', 0],
  ['width="4" height="4"', 0],
  ['style="width: 2px; height: 4.9px"', 1],
  ['style="width: 2px; height: 5px"', 0],
  ['width="2" height="5" hidden', 1],
  ['width="1"', 0],
  ['height="0"', 1],
  ['width="1%" height="1%"', 0],
  ['width="-1" height="1"', 0],
  ['width="120" height="40"', 0],
  ['style="WIDTH: .5px; height: 1PX"', 1],
  ['style="width: 0"', 1],
  ['style="width:1em;height:1em"', 0],
  ['width="1" height="1" style="width: auto"', 0],
  ['width="1" height="1" style="width: calc(20px)!important; width: 1px"', 0],
  ['hidden', 1],
  ['style="display:/* comment */none !important; display:block"', 1],
  ['style="display:none; display:block"', 0],
  ['style="opacity:0%"', 1],
  ['style="opacity:0.01"', 0],
  ['style="--example: \'display:none\'"', 0],
])('evaluates explicit size and hidden markers for %s', (attributes, possiblePixels) => {
  const { privacy } = inspectHtml(`<img src="${url}" ${attributes}>`);
  expect(privacy).toMatchObject({ remoteResources: 1, possiblePixels });
});

it('flags only the 2×2 image in the area test email without changing the score', async () => {
  const mail = await parseEml(loadFixture('privacy/pixel-area.eml'), DEFAULT_CONFIG);
  const verdict = analyzeMail(mail);
  expect(mail.htmlInfo?.privacy).toMatchObject({
    remoteResources: 2, possiblePixels: 1, pixelHost: 'small.example',
  });
  expect(verdict.score).toBe(0);
});

it('inherits explicit concealment and handles an inline visibility override', () => {
  const { privacy } = inspectHtml(`
    <div style="display:none"><img src="${url}"></div>
    <div style="visibility:hidden">
      <img src="//images.example/inherited.png">
      <img src="//images.example/visible.png" style="visibility:visible">
    </div>
    <img src="//images.example/public.png">
  `);
  expect(privacy).toMatchObject({ remoteResources: 4, possiblePixels: 2 });
});

it('reads ordinary and responsive images and simple inline or embedded backgrounds', () => {
  const result = inspectHtml(`
    <html><head><style>
      .card { background: url("https://css.example/image(1).png") no-repeat; }
      .card::after { content: "; background: url(https://ignored.example/string)"; }
      /* .comment { background: url(https://ignored.example/comment); } */
    </style></head><body>
      <table background="//images.example/table.png"><tr><td>data</td></tr></table>
      <div style="background-image: URL(https://css.example/inline.png), url('https://css.example/quoted;a.png')"></div>
      <picture>
        <source srcset="//images.example/large.png 800w">
        <img src="cid:logo" srcset="data:image/png;base64,AAAA 1x,&#10; //images.example/small.png 2x">
      </picture>
    </body></html>
  `);
  expect(result.limited).toBe(false);
  expect(result.privacy).toMatchObject({ remoteResources: 6, possiblePixels: 0, hostCount: 2 });
  expect(result.text).toBe('data');
});

it('ignores embedded, relative, commented and malformed references', () => {
  const result = inspectHtml(`
    <!-- <img src="${url}" hidden> -->
    &lt;img src="${url}" hidden&gt;
    <img src="cid:logo" width="1" height="1">
    <img src="data:image/png;base64,AAAA" hidden>
    <img src="#local">
    <img src="./local.png">
    <img src="https:relative">
    <template><img src="${url}"></template>
    <div style="background-image: url('https://ignored.example/missing-quote)"></div>
    <div style="background-image: url(https://ignored.example/unquoted space.png)"></div>
    <div style="background-image: url(#local), url(data:image/png;base64,AAAA)"></div>
  `);
  expect(result.limited).toBe(true);
  expect(result.privacy).toMatchObject({ remoteResources: 0, possiblePixels: 0, hostCount: 0 });
});

it('deduplicates resource references and promotes a repeated hidden image', () => {
  const result = inspectHtml(`
    <img src="${url}" width="120" height="40">
    <img src="//images.example/pixel.png#fragment" hidden>
    <img src="https://IMAGES.EXAMPLE:443/pixel.png" hidden>
    <img src="${url}?v=other">
    <img src="https://other.example/logo.png">
  `);
  expect(result.privacy).toMatchObject({ remoteResources: 3, possiblePixels: 1, hostCount: 2 });
});

it('retains bounded findings when resource limits are reached', () => {
  const images = Array.from({ length: MAX_HTML_ITEMS + 1 }, (_, i) => `<img src="${url}?id=${i}">`);
  const result = inspectHtml(`<img src="${url}?${'x'.repeat(MAX_HTML_URL_LENGTH)}">${images.join('')}`);
  expect(result.limited).toBe(true);
  expect(result.privacy).toMatchObject({ remoteResources: MAX_HTML_ITEMS, possiblePixels: 0, hostCount: 1 });
});

it('omits preview text suppressed by a declaration in a long inline style', () => {
  const style = '/* ordinary comment */'.repeat(1200) + 'display:none';
  const result = inspectHtml(`<div style="${style}">suppressed<img src="${url}"></div><p>visible</p>`);
  expect(result.text).toBe('visible');
  expect(result.privacy.possiblePixels).toBe(1);
});

it('reports privacy findings with counts and host-only evidence without requests or score changes', async () => {
  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('unexpected network request'));
  try {
    const html = `<img hidden src="https://sentinel-user:sentinel-pass@images.example/sentinel-path?k=sentinel-key#sentinel-fragment">
      <img src="https://other.example/logo.png">`;
    const mail = await parseEml(`Content-Type: text/html; charset=utf-8\r\n\r\n${html}`, DEFAULT_CONFIG);
    const verdict = analyzeMail(mail);
    const baseline = analyzeMail(mail, DEFAULT_CONFIG, ALL_CHECKS.filter(check => check !== checkPrivacy));
    expect(verdict.score).toBe(baseline.score);
    expect(verdict.level).toBe(baseline.level);
    const findings = verdict.signals.filter(isPrivacySignal);
    expect(findings).toEqual([
      { id: 'content.remote-resource', category: 'content', points: 0, title: '外部資源 2 個（2 個主機）', evidence: 'images.example' },
      { id: 'content.possible-pixel', category: 'content', points: 0, title: '疑似追蹤像素 1 個', evidence: 'images.example' },
    ]);
    expect(JSON.stringify(mail.htmlInfo)).not.toContain('sentinel-');
    expect(checkPrivacy(createMail(), { config: DEFAULT_CONFIG })).toEqual([]);
    expect(fetchSpy).not.toHaveBeenCalled();
  } finally {
    fetchSpy.mockRestore();
  }
});

it('groups URL privacy per message without modifying the parsed source, local score or pixel heuristic', async () => {
  const mail = await parseEml(loadFixture('privacy/url-privacy.eml'), DEFAULT_CONFIG);
  mail.links.push({ ...mail.links[0]!, text: 'duplicate' });
  const original = JSON.stringify(mail);
  const verdict = analyzeMail(mail);
  expect(verdict.score).toBe(0);
  expect(verdict.signals.filter(isPrivacySignal)).toEqual([
    expect.objectContaining({ id: 'link.tracking', points: 0, title: '2 個連結可能追蹤點擊' }),
    expect.objectContaining({ id: 'link.personal-data', points: 0, title: expect.stringMatching(/^2 .*電子信箱.*收件者學號/) }),
  ]);
  expect(JSON.stringify(verdict)).not.toMatch(/b12345678|synthetic-|%40|utm_/);
  expect(JSON.stringify(mail)).toBe(original);
  const disabled = scanMail(mail, { linkScan: false, attachmentScan: true });
  expect(disabled.verdict.signals.filter(isPrivacySignal)).toEqual([]);
  const large = { ...mail, to: Array(MAX_HTML_ITEMS + 1).fill(mail.to[0]) };
  expect(scanMail(large, { linkScan: true, attachmentScan: true }).coverage).toContain('analysis-limit');
  const { privacy } = inspectHtml('<img width="32" height="32" src="https://images.example/?gclid=synthetic-id&recipient=synthetic-user">');
  expect(privacy.resources).toMatchObject([{ tracking: true, personal: true, suspected: false }]);
  expect(JSON.stringify(privacy)).not.toContain('synthetic-');
});
