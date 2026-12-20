import { expect, it } from 'vitest';
import { analyzeMail } from '../src/core/engine';
import { createMail } from '../src/core/parse/mail';
import { buildPreview } from '../src/core/preview';

it.each(['<script type="text/plain">sample</script>', '<p onclick="">example</p>',
  '<a href="java&#x73;cript:">link</a>'])('warns once per message for active markup: %s', html => {
  const v = analyzeMail(createMail({ html: html.repeat(2) }));
  expect(v.signals.map(s => s.id)).toEqual(['content.active-html', 'auth.page-only']);
  expect(v.level).toBe('danger');
});
it.each([null, '<p>Hi</p>', '<!-- <script> -->', '&lt;script&gt;'])('allows inert formatting: %s', html => {
  const verdict = analyzeMail(createMail({ html }));
  expect(verdict.score).toBe(0);
  expect(verdict.signals.map(s => s.id)).toEqual(['auth.page-only']);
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
