import { describe, expect, it, vi } from 'vitest';
import { scanMail } from '../src/core/engine';
import { createMail } from '../src/core/parse/mail';
import { parseEml } from '../src/core/parse/mime';
import { buildPreview } from '../src/core/preview';
import { loadFixture, TEST_CONFIG } from './helpers';

const parse = (body: string) => parseEml('From: user@example.org\r\n' + body, TEST_CONFIG);

describe('plain-text preview', () => {
  it.each([
    ['filename', 10, ['attachment.bidi-name', 'attachment.hidden-suffix']],
    ['domains', 9, ['link.confusable-domain', 'link.confusable-label']],
    ['ordinary', 0, []],
  ] as const)('keeps the Unicode %s fixture consistent with the manual scan', async (name, score, ids) => {
    const mail = await parseEml(loadFixture('unicode/' + name + '.eml'), TEST_CONFIG);
    const result = scanMail(mail, { linkScan: true, attachmentScan: true });
    const preview = buildPreview(mail, false, result);
    expect(result.verdict.score).toBe(score);
    expect(result.verdict.signals.map(s => s.id)).toEqual(expect.arrayContaining([...ids]));
    expect(preview.partial).toBe(false);
    expect(preview.domains ?? []).toEqual(result.domains);
    expect(preview.filenames).toEqual(result.attachments.map(item => item.name));
    expect(JSON.stringify(preview)).not.toMatch(/\p{Bidi_Control}|\u200b|INERT PLACEHOLDER/u);
  });

  it('sends only the excerpt, hosts and sanitized filenames', async () => {
    const mail = await parseEml(loadFixture('gmail-display-name.eml'), TEST_CONFIG);
    const result = buildPreview(mail, false);
    expect(result.text).toContain('請開啟附件');
    expect(result.hosts).toEqual(['ntu-verify.example.org']);
    expect(result.filenames).toEqual(['帳號驗證.html']);
    expect(result.attachmentSuffixes).toEqual(['.html']);
    expect(result).not.toHaveProperty('alternateText');
    expect(Object.keys(result).sort()).toEqual(['attachmentSuffixes', 'filenames', 'hosts', 'partial', 'text', 'truncated']);
    expect(JSON.stringify(result)).not.toContain('gmail.com');
  });

  it('never renders or fetches remote content when converting HTML', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('unexpected request'));
    try {
      const mail = await parse('Content-Type: text/html; charset=utf-8\r\n\r\n' +
        '<head><title>omit</title></head><p>請見 <a href="//outside.example/t?q=secret">公告</a></p>' +
        '<img src="https://pixel.example/"><script type="text/plain">omit</script>' +
        '<style>omit</style><span hidden>omit</span><p>&lt;img&gt;</p>');
      const preview = buildPreview(mail, false);
      expect(preview.text).toBe('請見 公告\n<img>');
      expect(preview.hosts).toEqual(['outside.example']);
      expect(JSON.stringify(preview)).not.toMatch(/secret|pixel|omit/);
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('retains two different excerpts without inferring MIME provenance', async () => {
    const mail = await parse(['Content-Type: multipart/alternative; boundary=x', '', '--x',
      'Content-Type: text/plain', '', 'original', '--x', 'Content-Type: text/html', '',
      '<div>other</div>', '--x--', ''].join('\r\n'));
    expect(buildPreview(mail, false)).toMatchObject({ text: 'original', alternateText: 'other' });
  });

  it('handles missing bodies, clipped messages, plain text and long Unicode safely', () => {
    expect(buildPreview(createMail(), true)).toMatchObject({ text: '', partial: true, truncated: false });
    expect(buildPreview(createMail({ text: '<p>literal</p>' }), false).text).toBe('<p>literal</p>');
    const text = 'a'.repeat(3999) + '🔔';
    const result = buildPreview(createMail({ text, html: '<div>' + 'b'.repeat(4100) + '</div>' }), true);
    expect(result.text).toBe('a'.repeat(3999));
    expect(result.alternateText).toHaveLength(4000);
    expect(result).toMatchObject({ partial: true, truncated: true });
  });

  it('limits distinct web hosts and files, removes controls and preserves suffixes', () => {
    const links = Array.from({length: 21}, (_, i) => ({ href: 'https://h' + i + '.example/', host: 'h' + i + '.example', text: '' }));
    const attachments = Array.from({length: 21}, () => ({
      filename: '../\u202e' + '測'.repeat(200) + '.html', mimeType: '', content: null, size: 0,
    }));
    const result = buildPreview(createMail({ links: [links[0]!, ...links], attachments }), false);
    expect(result.hosts).toHaveLength(20);
    expect(result.hosts.at(-1)).toBe('h19.example');
    expect(result.filenames).toHaveLength(20);
    expect(result.filenames[0]).toMatch(/^\[RLO\]測+…測+\.html$/);
    expect(result.attachmentSuffixes).toEqual(Array(20).fill('.html'));
    expect(result.truncated).toBe(true);
  });

  it('uses the same inert attachment names with attachment checks disabled', () => {
    const mail = createMail({ attachments: [
      { filename: '報表\u202e.l\u200bnk. ', mimeType: '', content: null, size: 0 },
    ] });
    const enabled = buildPreview(mail, false, scanMail(mail, { linkScan: true, attachmentScan: true }));
    const disabled = buildPreview(mail, false, scanMail(mail, { linkScan: true, attachmentScan: false }));
    expect(disabled).toMatchObject({ disabled: ['attachment'], filenames: ['報表[RLO].l[ZWSP]nk.[SPACE]'],
      attachmentSuffixes: ['.lnk'] });
    expect(disabled.filenames).toEqual(enabled.filenames);
    expect(disabled.attachmentSuffixes).toEqual(enabled.attachmentSuffixes);
    expect(disabled).not.toHaveProperty('attachmentNotes');
    expect(enabled.attachmentNotes?.[0]).toContain('檔名含有可能掩飾副檔名的文字方向覆寫字元');
  });
});
