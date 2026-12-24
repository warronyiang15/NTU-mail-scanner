import { expect, it } from 'vitest';
import { analyzeMail, scanMail } from '../src/core/engine';
import { createMail } from '../src/core/parse/mail';
import { buildPreview } from '../src/core/preview';
import { parseEml } from '../src/core/parse/mime';
import { DEFAULT_CONFIG, DEFAULT_POLICY } from '../src/core/config';

it.each(['<script type="text/plain">sample</script>', '<p onclick="">example</p>',
  '<a href="java&#x73;cript:">link</a>',
  '<body title="notice onanimationstart=demo">',
  '<p onanimationstart="">example</p>',
])('warns once per message for active markup: %s', html => {
  const v = analyzeMail(createMail({ html: html.repeat(2) }));
  expect(v.signals.map(s => s.id)).toEqual(['content.active-html', 'auth.page-only']);
  expect(v).toMatchObject({ score: 6, level: 'danger' });
});
it.each([null, '<p>Hi</p>', '<!-- <script> -->', '&lt;script&gt;'])('allows inert formatting: %s', html => {
  const verdict = analyzeMail(createMail({ html }));
  expect(verdict.score).toBe(0);
  expect(verdict.signals.map(s => s.id)).toEqual(['auth.page-only']);
});
it.each([
  ['<body title="bgcolor=demo" name="memo style=animation-name:demo onanimationstart=demo>', '<body> 的 name 屬性內含 onanimationstart'],
  ['<body name="memo onanimationstart=demo"></body>', '<body> 的 name 屬性內含 onanimationstart'],
  ['<div onanimationstart="demo"></div>', '<div> 的 onanimationstart 事件屬性'],
])('raises the HTML event-handler warning during raw mail scanning for %s', async (markup, evidence) => {
  const raw = [
    'From: Sender <sender@example.test>',
    'To: Recipient <recipient@example.test>',
    'Subject: Meeting notes',
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset=UTF-8',
    '',
    '<p>Meeting notes</p>' + markup,
  ].join('\r\n');
  const mail = await parseEml(raw, DEFAULT_CONFIG);
  const result = scanMail(mail, DEFAULT_POLICY);
  expect(result.verdict).toMatchObject({ score: 9, level: 'danger' });
  expect(result.verdict.signals.filter(signal => signal.points > 0)).toEqual([
    expect.objectContaining({ id: 'content.unsafe-html-event-handler', points: 9, evidence }),
  ]);
  expect(buildPreview(mail, false, result).text).toBe('Meeting notes');
});
it('limits nested markup and tolerates invalid numeric character references', () => {
  const result = buildPreview(createMail({ html: '&#x110000;' + '<div>'.repeat(500) + 'omitted' }), false);
  expect(result.partial).toBe(true);
  expect(result.text).not.toContain('omitted');
});

it('reports capped decoded HTML and keeps the preceding text', () => {
  const html = '臺'.repeat(100000);
  const result = buildPreview(createMail({ html }), false);
  expect(result).toMatchObject({ partial: true, truncated: true, text: '臺'.repeat(4000) });
});
