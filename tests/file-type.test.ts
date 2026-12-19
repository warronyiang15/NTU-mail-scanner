import { describe, expect, it } from 'vitest';
import { inspectAttachments } from '../src/core/checks/attachments';
import { detectFileType, MAX_FILE_SAMPLE_BYTES, type FileType } from '../src/core/util/file-type';

const pdf = Uint8Array.of(0x25, 0x50, 0x44, 0x46, 0x2d);
const png = Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a);
const jpeg = Uint8Array.of(0xff, 0xd8, 0xff);
const gif87 = Uint8Array.of(0x47, 0x49, 0x46, 0x38, 0x37, 0x61);
const gif89 = Uint8Array.of(0x47, 0x49, 0x46, 0x38, 0x39, 0x61);

function pe(offset = 64): Uint8Array {
  const bytes = new Uint8Array(offset + 4);
  bytes.set([0x4d, 0x5a]);
  new DataView(bytes.buffer).setUint32(0x3c, offset, true);
  bytes.set([0x50, 0x45, 0, 0], offset);
  return bytes;
}

function zip(flags = 0, filenameLength = 1, extraLength = 0): Uint8Array {
  const bytes = new Uint8Array(30 + filenameLength + extraLength);
  bytes.set([0x50, 0x4b, 0x03, 0x04]);
  const view = new DataView(bytes.buffer);
  view.setUint16(6, flags, true);
  view.setUint16(26, filenameLength, true);
  view.setUint16(28, extraLength, true);
  bytes.fill(0x61, 30, 30 + filenameLength);
  return bytes;
}

const headers: [FileType, Uint8Array][] = [
  ['pdf', pdf], ['png', png], ['jpeg', jpeg], ['gif', gif87], ['gif', gif89],
  ['zip', zip()], ['pe', pe()],
];

describe('bounded header evidence', () => {
  it.each(headers)('recognizes the %s header from an offset view', (family, header) => {
    const bytes = new Uint8Array(header.length + 17);
    bytes.set(header, 13);
    expect(detectFileType(bytes.subarray(13, 13 + header.length))).toMatchObject({ family, coverage: null });
    expect(detectFileType(bytes).family).toBeNull();
  });

  it.each([
    null, new Uint8Array(0), new Uint8Array(32), pdf.subarray(0, 4), png.subarray(0, 7),
    jpeg.subarray(0, 2), gif87.subarray(0, 5), pe().subarray(0, 2), pe().subarray(0, 67),
    zip().subarray(0, 4), zip().subarray(0, 30), Uint8Array.of(0xd0, 0xcf, 0x11, 0xe0),
  ])('returns unknown for missing, short or unsupported evidence %#', bytes => {
    expect(detectFileType(bytes).family).toBeNull();
  });

  it('rejects invalid offsets and incorrect PE signatures', () => {
    for (const offset of [0, 4, 63, 0xffffffff]) {
      const bytes = pe();
      new DataView(bytes.buffer).setUint32(0x3c, offset, true);
      expect(detectFileType(bytes).family).toBeNull();
    }
    const bytes = pe();
    bytes[66] = 1;
    expect(detectFileType(bytes).family).toBeNull();
  });

  it('checks only the first complete ZIP local header and only flag bit 0', () => {
    expect(detectFileType(zip(0b11, 8, 4)).zipFirstEntryEncrypted).toBe(true);
    expect(detectFileType(zip(0b10)).zipFirstEntryEncrypted).toBe(false);
    expect(detectFileType(zip(1, 0)).zipFirstEntryEncrypted).toBeNull();
    expect(detectFileType(zip(1, 10, 3).subarray(0, 42)).zipFirstEntryEncrypted).toBeNull();
    const entries = new Uint8Array(62);
    entries.set(zip(), 0);
    entries.set(zip(1), 31);
    expect(detectFileType(entries).zipFirstEntryEncrypted).toBe(false);
  });

  it('recognizes a complete empty ZIP without asserting an encryption flag', () => {
    const bytes = new Uint8Array(22);
    bytes.set([0x50, 0x4b, 0x05, 0x06]);
    expect(detectFileType(bytes)).toMatchObject({ family: 'zip', zipFirstEntryEncrypted: null });
    bytes[20] = 1;
    expect(detectFileType(bytes)).toMatchObject({ family: null, coverage: 'unavailable-bytes' });
  });

  it('ignores bytes beyond both the per-file budget and the remaining shared budget', () => {
    expect(detectFileType(pe(MAX_FILE_SAMPLE_BYTES - 4)).family).toBe('pe');
    expect(detectFileType(pe(MAX_FILE_SAMPLE_BYTES))).toMatchObject({
      family: null, coverage: 'analysis-limit', sampledBytes: MAX_FILE_SAMPLE_BYTES,
    });
    expect(detectFileType(zip(1, MAX_FILE_SAMPLE_BYTES), MAX_FILE_SAMPLE_BYTES).zipFirstEntryEncrypted).toBeNull();
    expect(detectFileType(pe(), 65)).toMatchObject({ family: null, coverage: 'analysis-limit', sampledBytes: 65 });
    expect(detectFileType(png, 7)).toMatchObject({ family: null, coverage: 'analysis-limit', sampledBytes: 7 });
    expect(detectFileType(png, 0)).toMatchObject({ family: null, coverage: 'analysis-limit', sampledBytes: 0 });
  });
});

describe('signature comparison against both declarations', () => {
  const inspect = (filename: string, mimeType: string, content: Uint8Array | null) =>
    inspectAttachments([{ filename, mimeType, content, size: content?.byteLength ?? 0 }]);

  it('accepts correct PDF, ZIP-based Office and an unsupported compound-file header', () => {
    expect(inspect('notes.PDF', 'application/x-pdf', pdf).signals).toEqual([]);
    expect(inspect('notes.docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', zip()).signals).toEqual([]);
    expect(inspect('notes.xlsx', 'application/zip', zip()).signals).toEqual([]);
    expect(inspect('legacy.xls', 'application/vnd.ms-excel', Uint8Array.of(0xd0, 0xcf, 0x11, 0xe0)).signals).toEqual([]);
  });

  it('reports a known contradiction against either claim even when the other claim matches', () => {
    const suffix = inspect('photo.JPEG', 'application/zip', zip());
    expect(suffix.signals).toEqual([expect.objectContaining({
      id: 'attachment.signature-mismatch', points: 3, evidence: '副檔名 .jpeg，檔頭符合 ZIP 格式',
    })]);
    const mime = inspect('photo.gif', 'image/jpg', gif89);
    expect(mime.signals).toEqual([expect.objectContaining({
      id: 'attachment.signature-mismatch', evidence: '宣告 MIME image/jpg，檔頭符合 GIF',
    })]);
  });

  it('treats unknown names and generic MIME as making no format claim', () => {
    expect(inspect('', 'application/octet-stream', pdf).signals).toEqual([]);
    expect(inspect('notes.novel', 'application/unknown', png).signals).toEqual([]);
    expect(inspect('', 'image/png', gif89).signals.map(s => s.id)).toEqual(['attachment.signature-mismatch']);
    expect(inspect('notes.pdf', 'application/octet-stream', gif89).signals.map(s => s.id))
      .toEqual(['attachment.signature-mismatch']);
  });

  it('retains executable evidence for a disguised or nameless PE and scores it once', () => {
    expect(inspect('notes.pdf', 'application/pdf', pe()).signals.map(s => s.id))
      .toEqual(['attachment.executable', 'attachment.signature-mismatch']);
    expect(inspect('', 'application/octet-stream', pe()).signals.map(s => s.id)).toEqual(['attachment.executable']);
    expect(inspect('sample.exe', 'application/x-msdownload', pe()).signals.map(s => s.id))
      .toEqual(['attachment.executable']);
  });

  it('marks missing bytes while retaining independent findings and avoids a mismatch on short headers', () => {
    expect(inspect('setup.msi', 'application/x-msi', null)).toMatchObject({
      coverage: ['unavailable-bytes'], signals: [expect.objectContaining({ id: 'attachment.executable' })],
    });
    expect(inspect('notes.pdf', 'application/pdf', pe().subarray(0, 2)).signals).toEqual([]);
    expect(inspect('notes.pdf', 'application/pdf', new Uint8Array(0))).toMatchObject({
      coverage: ['unavailable-bytes'], signals: [],
    });
  });

  it('labels uninspected archive contents separately from its outer format and flag', () => {
    expect(inspect('notes.zip', 'application/x-zip-compressed', zip())).toMatchObject({
      coverage: ['unavailable-bytes'], signals: [], items: [{ embeddedContentUninspected: true }],
    });
    expect(inspect('', 'application/octet-stream', zip(1))).toMatchObject({
      signals: [expect.objectContaining({ id: 'attachment.encrypted-zip', points: 3 })],
      items: [{ embeddedContentUninspected: true }],
    });
    const truncated = inspect('notes.ZIP', 'application/zip', zip(1).subarray(0, 30));
    expect(truncated).toMatchObject({ signals: [], coverage: ['unavailable-bytes'] });
  });
});
