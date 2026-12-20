import { describe, expect, it, vi } from 'vitest';
import { checkAttachments, inspectAttachments } from '../src/core/checks/attachments';
import { createMail } from '../src/core/parse/mail';
import { parseEml } from '../src/core/parse/mime';
import type { Attachment } from '../src/core/types';
import {
  ATTACHMENT_CATALOG_VERSION, ATTACHMENT_EXTENSION_CATALOG, getAttachmentExtension,
} from '../src/core/util/attachment-catalog';
import { MAX_ATTACHMENTS } from '../src/core/util/file-type';
import { MAX_FILENAME_LENGTH } from '../src/core/util/filename';
import { TEST_CONFIG } from './helpers';

function attachment(filename: string, mimeType = 'application/octet-stream'): Attachment {
  return { filename, mimeType, content: Uint8Array.of(0), size: 1 };
}

function scores(attachments: Attachment[]): Record<string, number> {
  return Object.fromEntries(inspectAttachments(attachments).signals.map(signal => [signal.id, signal.points]));
}

const families = [
  ['windows-executable', 5, 'exe com scr pif dll cpl sys'],
  ['shortcut', 5, 'lnk url scf website library-ms search-ms rdp'],
  ['windows-installer', 5, 'msi msp mst msix msixbundle appx appxbundle appinstaller'],
  ['script', 5, 'bat cmd ps1 psm1 vbs vbe vb js jse mjs wsf wsh wsc sct hta sh command'],
  ['system', 5, 'msc reg chm inf diagcab'],
  ['platform-package', 5, 'jar jnlp apk app pkg deb rpm elf'],
  ['disk-image', 5, 'iso img vhd vhdx dmg'],
  ['native-addin', 5, 'xll'],
  ['macro', 3, 'docm dotm xlsm xltm xlam xlsb pptm potm ppsm ppam sldm xla ppa'],
  ['html', 3, 'html htm xhtml'],
  ['archive', 0, 'zip rar 7z tar gz bz2 xz z cab ace arj lzh lha'],
  ['document', 0, 'pdf rtf doc dot xls xlt ppt pps docx dotx xlsx xltx pptx ppsx one onepkg odt ods odp csv slk iqy'],
  ['web', 0, 'svg svgz mht mhtml xht xml'],
  ['media', 0, 'png jpg jpeg gif webp bmp tif tiff txt ics eml msg'],
] as const;

describe('attachment type catalog', () => {
  it('has a version and contains exactly one entry for every literal suffix in the plan', () => {
    const registered = ATTACHMENT_EXTENSION_CATALOG.map(entry => entry.extension);
    expect(ATTACHMENT_CATALOG_VERSION).toBeGreaterThan(0);
    expect(registered).toHaveLength(127);
    expect(new Set(registered).size).toBe(127);
    expect([...registered].sort()).toEqual(families.flatMap(([, , list]) => list.split(' ')).sort());
  });

  it.each(families)('matches the %s family case-insensitively and scores every registered suffix', (group, points, list) => {
    const rule = group === 'macro' ? 'macro-capable' : group === 'html' ? 'html' : 'executable';
    for (const extension of list.split(' ')) {
      const uppercase = extension.toUpperCase();
      expect(getAttachmentExtension(uppercase)).toMatchObject({ group, points, extension });
      expect(scores([attachment('file.' + uppercase)])).toEqual(points ? { ['attachment.' + rule]: points } : {});
      expect(getAttachmentExtension('.' + extension)).toBeUndefined();
      expect(getAttachmentExtension(extension + '-unknown')).toBeUndefined();
      expect(getAttachmentExtension(extension + '\n')).toBeUndefined();
    }
  });

  it('distinguishes declared shortcuts, installers, scripts, executables and disk images in evidence', () => {
    for (const [name, label] of [
      ['file.LnK', 'Windows 捷徑'], ['file.MsI', 'Windows 安裝或更新套件'], ['file.js', '自動化腳本'],
      ['file.iso', '磁碟映像'], ['file.exe', 'Windows 執行檔'],
    ] as const) {
      const { signals } = inspectAttachments([attachment(name)]);
      expect(signals).toEqual([expect.objectContaining({ id: 'attachment.executable', points: 5, evidence: name })]);
      expect(signals[0]?.title).toContain(label);
    }
    expect(scores([attachment('file.msi2'), attachment('file.lnkx'), attachment('file.lnK')]))
      .toEqual({ 'attachment.executable': 5 });
    expect(getAttachmentExtension('lnK')).toBeUndefined();
    expect(scores([attachment('file.msi2'), attachment('file.lnkx'), attachment('file.new-format')])).toEqual({});
  });
});

describe('attachment findings', () => {
  it.each([
    'report.pdf.exe', 'report.pdf.final.lnk', 'invoice.pdf.v2.msi',
    'capture.PNG.2026..draft.v2.JS',
  ])('uses the complete suffix chain on %s', filename => {
    expect(scores([attachment(filename)])).toEqual({
      'attachment.executable': 5, 'attachment.double-extension': 3,
    });
  });

  it('uses the final suffix alone for type and does not count the stem as a document', () => {
    expect(scores([attachment('report.v2.pdf'), attachment('report.js.pdf'),
      attachment('archive.tar.gz'), attachment('chapter.part.notes.txt')])).toEqual({});
    expect(scores([attachment('pdf.exe')])).toEqual({ 'attachment.executable': 5 });
    expect(scores([attachment('cover.jpg.v1.htm')])).toEqual({
      'attachment.html': 3, 'attachment.double-extension': 3,
    });
    expect(scores([attachment('invoice.pdf.final.xlsm')])).toEqual({
      'attachment.macro-capable': 3, 'attachment.double-extension': 3,
    });
  });

  it('uses specific MIME independently and excludes the message body', () => {
    expect(scores([attachment(''), attachment('file', 'application/octet-stream')])).toEqual({});
    expect(scores([attachment('', ' Application/XHTML+XML; charset=UTF-8 '),
      attachment('unknown', 'application/vnd.ms-excel.sheet.binary.macroEnabled.12'),
      attachment('download', 'application/x-msi')])).toEqual({
      'attachment.html': 3, 'attachment.macro-capable': 3, 'attachment.executable': 5,
    });
    expect(checkAttachments(createMail({ html: '<p>message body</p>' }), { config: TEST_CONFIG })).toEqual([]);
  });

  it('deduplicates score signals per message and keeps findings for every inspected file', () => {
    const { signals, items } = inspectAttachments([
      attachment('one.pdf.exe'), attachment('two.pdf.exe'), attachment('three.ISO'),
      attachment('plain.txt'),
    ]);
    expect(signals.map(signal => signal.id)).toEqual(['attachment.executable', 'attachment.double-extension']);
    expect(items.map(item => [item.name, item.signals.length, item.embeddedContentUninspected])).toEqual([
      ['one.pdf.exe', 2, false], ['two.pdf.exe', 2, false], ['three.ISO', 1, true], ['plain.txt', 0, false],
    ]);
  });

  it('uses the stronger spoofing signal per file and keeps independent type evidence', () => {
    const disguised = attachment('報表\u202e．ＰＤＦ．2026.l\u200bnk.\u3000');
    expect(scores([disguised])).toEqual({
      'attachment.executable': 5, 'attachment.double-extension': 3, 'attachment.bidi-name': 3,
    });
    const hidden = attachment('報表．ＰＤＦ．2026.l\u200bnk.\u3000');
    expect(scores([hidden])).toEqual({
      'attachment.executable': 5, 'attachment.double-extension': 3, 'attachment.hidden-suffix': 2,
    });
    expect(scores([attachment('readme.txt. '), attachment('readme.t\u2060xt')])).toEqual({
      'attachment.hidden-suffix': 2,
    });
    expect(scores([attachment('memo.l\u200enk')])).toEqual({
      'attachment.executable': 5, 'attachment.hidden-suffix': 2,
    });
    expect(scores([attachment('الملف.pdf'), attachment('הערות.pdf'), attachment('👩\u200d💻.pdf'),
      attachment('\u2067الملف\u2069\u200f.pdf'), attachment('\u2067الملف.pdf\u2069'), attachment('file. ')])).toEqual({});
  });

  it('inspects every decoded MIME name locally, including an override outside the display excerpt', async () => {
    const names = ['a'.repeat(200) + '\u202e' + 'b'.repeat(200) + '.LnK',
      'memo\u202d.MsI', '\u2067הערות\u2069.pdf'];
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('unexpected request'));
    try {
      const mail = await parseEml(['From: test@example.test', 'Content-Type: multipart/mixed; boundary=x', '',
        ...names.flatMap(name => ['--x', 'Content-Type: application/octet-stream',
          `Content-Disposition: attachment; filename*=UTF-8''${encodeURIComponent(name)}`, '', 'INERT']),
        '--x--', ''].join('\r\n'), TEST_CONFIG);
      expect(mail.attachments.map(file => file.filename)).toEqual(names);
      const { items, signals } = inspectAttachments(mail.attachments);
      expect(signals.map(({ id, points }) => [id, points])).toEqual([
        ['attachment.executable', 5], ['attachment.bidi-name', 3],
      ]);
      expect(items.map(({ suffix }) => suffix)).toEqual(['.lnk', '.msi', '.pdf']);
      expect(items.map(item => item.signals.map(({ id }) => id))).toEqual([
        ['attachment.executable', 'attachment.bidi-name'], ['attachment.executable', 'attachment.bidi-name'], [],
      ]);
      expect(items[0]?.name).toMatch(/\[RLO\].*\.LnK$/);
      expect(items[1]?.name).toBe('memo[LRO].MsI');
      expect(items.map(item => item.name).join('')).not.toMatch(/\p{Bidi_Control}/u);
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('preserves early findings and flags filename and attachment-count limits', () => {
    const inputs = [attachment('first.pdf.exe'), attachment('a'.repeat(MAX_FILENAME_LENGTH + 1), 'text/html'),
      ...Array.from({ length: MAX_ATTACHMENTS - 2 }, () => attachment('readme.txt')),
      attachment('late.xlsm')];
    const { signals, items, coverage } = inspectAttachments(inputs);
    expect(items).toHaveLength(MAX_ATTACHMENTS);
    expect(coverage).toEqual(['analysis-limit']);
    expect(signals.map(s => s.id)).toEqual(['attachment.executable', 'attachment.double-extension', 'attachment.html']);
    expect(items[1]?.name).toBe('（檔名過長）');
  });
});
