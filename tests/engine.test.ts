import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeEml, analyzeMail, analyzeMailDetailed, scanMail } from '../src/core/engine';
import { parseEml } from '../src/core/parse/mime';
import { createMail } from '../src/core/parse/mail';
import { MAX_HTML_ITEMS } from '../src/core/parse/html-limits';
import type { Check } from '../src/core/types';
import { loadFixture, TEST_CONFIG } from './helpers';

const fixtures = readdirSync(join(import.meta.dirname, 'fixtures')).filter((f) => f.endsWith('.eml'));

describe('analyzeEml', () => {
  it('scores the HTML attachment independently of the misleading link and leaves legitimate mail alone', async () => {
    const verdict = await analyzeEml(loadFixture('gmail-display-name.eml'));
    expect(verdict.signals.map(s => s.id)).toEqual(expect.arrayContaining(['attachment.html', 'link.display-mismatch']));
    const legit = await analyzeEml(loadFixture('ntu-cc-legit.eml'));
    expect(legit.signals.filter(s => s.category === 'attachment')).toEqual([]);
  });

  it('compares the actual decoded bytes to the MIME and filename once per message', async () => {
    const verdict = await analyzeEml(loadFixture('attachments/signature-mismatch.eml'));
    expect(verdict.score).toBe(3);
    expect(verdict.signals.map(s => s.id)).toEqual(['attachment.signature-mismatch', 'auth.no-gateway-result']);
  });

  it('keeps content and privacy independent of disabled link and attachment rules', async () => {
    const mail = await parseEml(loadFixture('attachments/multiple-suffix.eml'), TEST_CONFIG);
    const result = scanMail({ ...mail, html: '<img hidden src="https://images.example.test/p">' },
      { linkScan: false, attachmentScan: false });
    expect(result.attachments).toEqual([]);
    expect(result.disabled).toEqual(['link', 'attachment']);
    expect(result.verdict.signals.map(s => s.id)).toContain('content.possible-pixel');
    expect(result.verdict.signals.some(s => s.category === 'link' || s.category === 'attachment')).toBe(false);
    expect(result.verdict.score).toBe(0);
  });

  it.each(fixtures)('produces a valid verdict for %s', async (name) => {
    const v = await analyzeEml(loadFixture(name), TEST_CONFIG);
    expect(v.score).toBeGreaterThanOrEqual(0);
    expect(v.score).toBeLessThanOrEqual(10);
    // Only the forged mail has no trusted auth result
    expect(v.authChecked).toBe(name !== 'forged-internal-auth.eml');
  });

  it('flags a Reply-To pointing to another domain (example rule)', async () => {
    const v = await analyzeEml(loadFixture('lookalike-ntu-edu-tw.eml'), TEST_CONFIG);
    expect(v.signals.map((s) => s.id)).toContain('sender.reply-to-mismatch');
  });
});

describe('analyzeMail', () => {
  it('keeps early privacy findings and reports the resource limit for a direct HTML caller', () => {
    const html = '<img hidden src="//pixel.example/p">' +
      Array.from({ length: MAX_HTML_ITEMS }, (_, i) => `<img src="//images.example/${i}">`).join('');
    const mail = createMail({ source: 'eml', html });
    const { coverage, verdict } = analyzeMailDetailed(mail, TEST_CONFIG);
    expect(coverage).toEqual(['analysis-limit']);
    expect(verdict.score).toBe(0);
    expect(verdict.signals).toContainEqual(expect.objectContaining({
      id: 'content.possible-pixel', evidence: 'pixel.example',
    }));
    expect(mail).not.toHaveProperty('htmlInfo');
  });

  it('keeps going when one check throws', () => {
    const broken: Check = () => {
      throw new Error('boom');
    };
    const ok: Check = () => [{ id: 'content.t', category: 'content', points: 3, title: 't' }];
    const v = analyzeMail(createMail(), TEST_CONFIG, [broken, ok]);
    const result = analyzeMailDetailed(createMail(), TEST_CONFIG, [broken, ok]);
    expect(result.coverage).toEqual(['dom-only', 'check-error']);
    expect(result.verdict).toEqual(v);
    expect(v.score).toBe(3);
    expect(v.authChecked).toBe(false);
  });
});
