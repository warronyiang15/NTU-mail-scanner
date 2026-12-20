import { describe, expect, it, vi } from 'vitest';
import { inspectAttachments } from '../src/core/checks/attachments';
import { DEFAULT_POLICY } from '../src/core/config';
import { scanMail } from '../src/core/engine';
import { createMail } from '../src/core/parse/mail';
import { parseEml } from '../src/core/parse/mime';
import { buildPreview } from '../src/core/preview';
import type { Attachment } from '../src/core/types';
import * as reader from '../src/core/util/archive';
import { MAX_ATTACHMENT_SAMPLE_BYTES, MAX_FILE_SAMPLE_BYTES } from '../src/core/util/file-type';
import { zipFixture } from './archive-fixture';
import { loadFixture, TEST_CONFIG } from './helpers';

function file(filename: string, content: Uint8Array, mimeType = 'application/octet-stream'): Attachment {
  return { filename, content, size: content.length, mimeType };
}

const scan = (...attachments: Attachment[]) => scanMail(createMail({ source: 'eml', attachments }), DEFAULT_POLICY);
const sample = (name: string, sourceCapped = false) =>
  parseEml(loadFixture('archives/' + name + '.eml'), TEST_CONFIG, { sourceCapped });

describe('archive checks through MIME, scoring and preview', () => {
  it.each([
    ['ordinary', 0, 'complete', false],
    ['later-shortcut', 8, 'complete', false],
    ['nested', 0, 'complete', true],
    ['truncated', 0, 'incomplete', true],
  ] as const)('distinguishes %s from payload inspection', async (fixture, score, status, partial) => {
    const mail = await sample(fixture);
    const result = scanMail(mail, DEFAULT_POLICY);
    expect(result.verdict.score).toBe(score);
    expect(result.attachments[0]?.archive?.status).toBe(status);
    const preview = buildPreview(mail, false, result);
    expect(preview.partial).toBe(partial);
    expect(JSON.stringify(preview)).not.toMatch(/PLAIN TEXT|reports\/|Meeting notes|UEsDB/);
    if (fixture === 'ordinary') expect(preview.archiveEntries).toEqual([[
      { name: 'notes.txt', suffix: '.txt', reasons: [] },
      { name: 'summary.csv', suffix: '.csv', reasons: [] },
    ]]);
    if (fixture === 'nested') expect(preview.archiveEntries?.[0]?.[0]?.reasons.join()).toContain('未檢查其內容');
    if (fixture === 'later-shortcut') {
      expect(preview.archiveEntries).toEqual([[{ name: 'readme.txt', suffix: '.txt', reasons: [] }, {
        name: 'report.pdf.v2.LnK', suffix: '.lnk', reasons: [expect.stringContaining('捷徑'), expect.stringContaining('多重副檔名')],
      }]]);
      expect(preview.attachmentNotes?.[0]).toContain('僅檢查壓縮檔目錄，未檢查檔案內容');
    }
  });

  it('retains §2 and E checks per member and scores each ID once across files', () => {
    const zip = zipFixture([
      { name: 'installer.exe/' }, { name: 'installer.exe/notes.txt' },
      { name: 'private/報表.PDF.v2.\u202eMsI', encrypted: true },
      { name: 'other.l\u200bnk' }, { name: 'notes.htm' }, { name: 'a.xlsm' },
    ]);
    const result = scan(file('plain.txt', Uint8Array.of(0)), file('outer.zip', zip),
      file('second.zip', zip), file('other.exe', Uint8Array.of(0)));
    const scores = result.verdict.signals.map(s => [s.id, s.points]);
    expect(scores).toHaveLength(7);
    expect(Object.fromEntries(scores)).toEqual({
      'attachment.executable': 5, 'attachment.double-extension': 3, 'attachment.encrypted-zip': 3,
      'attachment.bidi-name': 3, 'attachment.hidden-suffix': 2, 'attachment.html': 3, 'attachment.macro-capable': 3,
    });
    expect(result.verdict.signals[0]!.evidence).toBe('#2 outer.zip › 報表.PDF.v2.[RLO]MsI');
    expect(result.attachments[1]?.archive?.entries).toHaveLength(5);
    expect(result.attachments[2]?.archive?.entries[1]?.suffix).toBe('.msi');
    expect(JSON.stringify(result)).not.toMatch(/private|\p{Bidi_Control}|\u200b/u);
  });

  it('distinguishes unsafe paths from conflicting declarations without exposing paths', () => {
    const paths = zipFixture([{ name: '../private/report.txt' }]);
    const conflict = zipFixture([{ name: 'document.txt' }]);
    conflict[30] = 65;
    const result = scan(file('paths.zip', paths), file('bad.zip', conflict));
    expect(result.verdict.signals.map(s => s.id)).toEqual(['attachment.archive-traversal', 'attachment.archive-conflict']);
    expect(result.verdict.score).toBe(0);
    expect(result.coverage).toContain('archive-incomplete');
    expect(result.attachments[1]?.archive?.status).toBe('conflict');
    expect(JSON.stringify(result)).not.toMatch(/private|\.\.\//);
  });

  it('reserves directory inspection for general archives and recognizes disguised ZIP headers', () => {
    const zip = zipFixture([{ name: 'sample.lnk' }]);
    const result = scan(file('lesson.docx', zip, 'application/zip'), file('report.xlsx', zip),
      file('slides', zip, 'application/vnd.openxmlformats-officedocument.presentationml.presentation'),
      file('photo.jpg', zip, 'image/jpeg'));
    expect(result.attachments.slice(0, 3).every(item => !item.archive && !item.signals.length)).toBe(true);
    expect(result.attachments[3]?.signals.map(s => s.id)).toEqual(['attachment.signature-mismatch', 'attachment.executable']);
  });

  it('reports limited coverage for unsupported formats including renamed archives', () => {
    const result = scan(file('one.rar', Uint8Array.of(0)), file('two.7z', Uint8Array.of(0)),
      file('three.dat', Uint8Array.of(0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c)),
      file('four.bin', Uint8Array.of(0x52, 0x61, 0x72, 0x21, 0x1a, 7, 1, 0)));
    expect(result.coverage).toEqual(['archive-incomplete']);
    expect(result.attachments.every(item => item.archive?.status === 'unsupported')).toBe(true);
    expect(result.verdict.signals).toEqual([]);
  });

  it('never invokes the reader when disabled or capped, including a complete-looking prefix', async () => {
    const mail = await sample('later-shortcut');
    const capped = await sample('later-shortcut', true);
    const spy = vi.spyOn(reader, 'inspectZip');
    try {
      const off = scanMail(mail, { ...DEFAULT_POLICY, attachmentScan: false });
      expect(off.attachments).toEqual([]);
      expect(buildPreview(mail, false, off).archiveEntries).toBeUndefined();
      const partial = scanMail(capped, DEFAULT_POLICY);
      expect(partial.coverage).toContain('source-cap');
      expect(partial.verdict.signals.filter(s => s.category === 'attachment')).toEqual([]);
      const short = file('notes.zip', zipFixture([{ name: 'first.txt', encrypted: true }, { name: 'late.exe' }]));
      short.size++;
      const unavailable = scan(short);
      expect(unavailable.verdict.signals.map(s => s.id)).toEqual(['attachment.encrypted-zip']);
      expect(unavailable.coverage).toContain('unavailable-bytes');
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });

  it('shares member and metadata limits across archives and protects the header budget', () => {
    const prefix = zipFixture(Array.from({ length: 50 }, (_, i) => ({ name: i ? i + '.txt' : 'sample.msi' })));
    const late = zipFixture([{ name: 'late.html' }]);
    const many = inspectAttachments([file('1.zip', prefix), file('2.zip', prefix), file('3.zip', late)]);
    expect(many.coverage).toContain('analysis-limit');
    expect(many.signals.map(s => s.id)).toEqual(['attachment.executable']);
    expect(many.items[2]?.archive?.status).toBe('limit');

    const spy = vi.spyOn(reader, 'inspectZip');
    try {
      const large = zipFixture([{ name: 'notes.txt', payload: new Uint8Array(4500) }], new Uint8Array(60000));
      const files = Array.from({ length: 100 }, (_, i) => file(i + '.zip', large));
      const result = inspectAttachments(files);
      const reads = spy.mock.results.reduce((sum, r) => sum + r.value.sampledBytes, 0);
      expect(reads).toBeGreaterThan(60000);
      expect(reads).toBeLessThanOrEqual(reader.MAX_ARCHIVE_METADATA_BYTES);
      expect(reads + files.length * MAX_FILE_SAMPLE_BYTES).toBeLessThanOrEqual(MAX_ATTACHMENT_SAMPLE_BYTES);
      expect(result.coverage).toContain('analysis-limit');
    } finally {
      spy.mockRestore();
    }
  });

  it('does not infer file signatures from member payloads or inspect nested containers', () => {
    const data = zipFixture([{ name: 'test.lnk' }]);
    const result = scan(file('test.zip', zipFixture([{ name: 'plain.pdf', payload: data }, { name: 'inner.zip', payload: data }])));
    expect(result.verdict.signals).toEqual([]);
    expect(result.attachments[0]?.archive?.entries.map(f => f.name)).toEqual(['plain.pdf', 'inner.zip']);
    expect(result.coverage).toContain('archive-incomplete');
  });

  it('keeps deflated member checks local without decompression, file handles or remote calls', async () => {
    const mail = await sample('later-shortcut');
    const forbidden = vi.fn(() => { throw new Error('unexpected I/O'); });
    for (const api of ['fetch', 'DecompressionStream', 'FileReader', 'XMLHttpRequest']) vi.stubGlobal(api, forbidden);
    const objects = vi.spyOn(URL, 'createObjectURL').mockImplementation(forbidden);
    try {
      const result = scanMail(mail, DEFAULT_POLICY);
      expect(result.coverage).toEqual([]);
      expect(result.verdict.score).toBe(8);
      expect(forbidden).not.toHaveBeenCalled();
    } finally {
      objects.mockRestore();
      vi.unstubAllGlobals();
    }
  });
});
