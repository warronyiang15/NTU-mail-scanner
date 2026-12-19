import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeEml, analyzeMail, analyzeMailDetailed } from '../src/core/engine';
import { createMail } from '../src/core/parse/mail';
import { MAX_HTML_ITEMS } from '../src/core/parse/html-limits';
import type { Check } from '../src/core/types';
import { loadFixture, TEST_CONFIG } from './helpers';

const fixtures = readdirSync(join(import.meta.dirname, 'fixtures')).filter((f) => f.endsWith('.eml'));

describe('analyzeEml', () => {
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
