import { describe, expect, it } from 'vitest';
import {
  MAX_ATTACHMENT_EVIDENCE_LENGTH, MAX_FILENAME_LENGTH, parseAttachmentFilename,
} from '../src/core/util/filename';

describe('attachment filename parsing', () => {
  it('strips both path styles, normalizes Unicode and preserves the suffix chain', () => {
    expect(parseAttachmentFilename('C:\\private\\folder/正常\uff0e\uff30\uff24\uff26..v1.MsI.\u3000')).toMatchObject({
      suffix: 'msi', displaySuffix: '.msi', literalSuffix: '', precedingSuffixes: ['pdf', '', 'v1'],
      flags: { trailingPadding: true, emptySegments: true, pathComponents: true, ambiguous: true },
    });
    expect(parseAttachmentFilename('private\uff0ffile.PDF').displayName).toBe('file.PDF');
    expect(parseAttachmentFilename('file.pdf\n').literalSuffix).toBe('');
    expect(parseAttachmentFilename('archive.tar.gz.  ').displayName).toBe('archive.tar.gz.[SPACE][SPACE]');
  });

  it('records raw overrides before path removal or display clipping and retains the final suffix', () => {
    const name = 'a'.repeat(300) + '\u202e' + '測'.repeat(200) + '.LNK';
    const result = parseAttachmentFilename(name);
    expect(result).toMatchObject({
      suffix: 'lnk', displaySuffix: '.lnk', displayTruncated: true, literalSuffix: 'lnk',
      flags: { bidiOverride: true, rightToLeftOverride: true, ambiguous: true },
    });
    expect(result.displayName).toMatch(/\[RLO\].*\.LNK$/);
    expect(result.displayName.length).toBeLessThanOrEqual(MAX_ATTACHMENT_EVIDENCE_LENGTH);
    expect(result.displayName).not.toMatch(/\p{Bidi_Control}/u);
    expect(parseAttachmentFilename('名字\u202d.docx').flags.leftToRightOverride).toBe(true);
    expect(parseAttachmentFilename('hidden\u202e/path/file.pdf').displayName).toBe('[RLO]file.pdf');
  });

  it('retains override evidence even when the name exceeds the analysis budget', () => {
    const name = 'a'.repeat(MAX_FILENAME_LENGTH) + '\u202e' + 'b'.repeat(MAX_FILENAME_LENGTH) + '.lnk';
    expect(parseAttachmentFilename(name)).toMatchObject({
      limited: true, displayName: '（檔名過長）[RLO]', displayTruncated: true, suffix: '', literalSuffix: '',
      flags: { bidiOverride: true, ambiguous: true },
    });
  });

  it('labels controls without confusing legitimate directional formatting with overrides', () => {
    const rtl = parseAttachmentFilename('\u2067الملف\u2069\u200f.pdf');
    expect(rtl.flags).toMatchObject({ bidiOverride: false, bidiMark: true, bidiIsolate: true, invisibleInSuffix: false });
    expect(rtl.displayName).toBe('[RLI]الملف[PDI][RLM].pdf');
    const hidden = parseAttachmentFilename('報表.ln\u200bk');
    expect(hidden).toMatchObject({
      suffix: 'lnk', displaySuffix: '.lnk', literalSuffix: '', flags: { invisibleInSuffix: true, invisible: true, ambiguous: true },
    });
    expect(hidden.displayName).toBe('報表.ln[ZWSP]k');
    expect(parseAttachmentFilename('👩\u200d💻.pdf')).toMatchObject({
      displayName: '👩[ZWJ]💻.pdf', suffix: 'pdf', flags: { invisible: true, invisibleInSuffix: false },
    });
  });

  it('preserves Chinese, Arabic, Hebrew, accented, emoji, and versioned names', () => {
    for (const name of ['中文.pdf', 'الملف.pdf', 'הערות.pdf', 'résumé.pdf', '📄.pdf', 'chapter.v2.pdf']) {
      expect(parseAttachmentFilename(name)).toMatchObject({
        displayName: name, suffix: 'pdf', literalSuffix: 'pdf',
        flags: { bidiOverride: false, invisibleInSuffix: false, ambiguous: false },
      });
    }
    expect(parseAttachmentFilename('')).toMatchObject({
      displayName: '（未命名附件）', suffix: '', displaySuffix: '', flags: { ambiguous: true },
    });
  });

  it('bounds displayed suffixes and keeps the logical suffix when padding fills the excerpt', () => {
    const padded = parseAttachmentFilename('報表.MsI' + ' '.repeat(200));
    expect(padded).toMatchObject({ displaySuffix: '.msi', displayTruncated: true });
    expect(padded.displayName).toMatch(/\.msi$/);
    const emptySuffix = parseAttachmentFilename('a.' + '\u200b'.repeat(9000));
    expect(emptySuffix).toMatchObject({ displaySuffix: '', displayTruncated: true });
    expect(emptySuffix.displayName.length).toBeLessThanOrEqual(MAX_ATTACHMENT_EVIDENCE_LENGTH);
    expect(emptySuffix.displayName).not.toContain('\u200b');
    const unusuallyLong = parseAttachmentFilename('x.' + '🎁'.repeat(170));
    expect(unusuallyLong.displaySuffix.length).toBeLessThanOrEqual(80);
    expect(unusuallyLong.displayName.length).toBeLessThanOrEqual(MAX_ATTACHMENT_EVIDENCE_LENGTH);
    expect(unusuallyLong.displayName).not.toMatch(/\p{Cs}/u);
  });
});
