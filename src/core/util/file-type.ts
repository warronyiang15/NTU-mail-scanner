export const MAX_ATTACHMENTS = 100;
export const MAX_ATTACHMENT_SAMPLE_BYTES = 512 * 1024;
export const MAX_FILE_SAMPLE_BYTES = 4 * 1024;

export type FileType = 'pdf' | 'png' | 'jpeg' | 'gif' | 'zip' | 'pe';
export type AttachmentCoverage = 'analysis-limit' | 'unavailable-bytes' | 'archive-incomplete' | 'html-unsupported';

export const FILE_TYPE_LABELS: Readonly<Record<FileType, string>> = {
  pdf: 'PDF',
  png: 'PNG',
  jpeg: 'JPEG',
  gif: 'GIF',
  zip: 'ZIP 格式',
  pe: 'Windows 執行檔',
};

export interface FileTypeEvidence {
  family: FileType | null;
  archiveHint?: 'unsupported' | 'zip';
  zipFirstEntryEncrypted: boolean | null;
  coverage: AttachmentCoverage | null;
  sampledBytes: number;
}

const SIGNATURES = [
  { family: 'pdf', bytes: [0x25, 0x50, 0x44, 0x46, 0x2d] },
  { family: 'png', bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] },
  { family: 'jpeg', bytes: [0xff, 0xd8, 0xff] },
  { family: 'gif', bytes: [0x47, 0x49, 0x46, 0x38, 0x37, 0x61] },
  { family: 'gif', bytes: [0x47, 0x49, 0x46, 0x38, 0x39, 0x61] },
] as const;

function matches(bytes: Uint8Array, signature: readonly number[], offset = 0): boolean {
  return offset + signature.length <= bytes.byteLength
    && signature.every((byte, index) => bytes[offset + index] === byte);
}

export function detectFileType(
  content: Uint8Array | null,
  remainingBytes = MAX_FILE_SAMPLE_BYTES,
): FileTypeEvidence {
  const sampledBytes = Math.min(content?.byteLength ?? 0, MAX_FILE_SAMPLE_BYTES, remainingBytes);
  const blank = { family: null, zipFirstEntryEncrypted: null, coverage: null, sampledBytes };
  if (!content?.byteLength) return { ...blank, coverage: 'unavailable-bytes' };
  if (sampledBytes <= 0) return { ...blank, sampledBytes: 0, coverage: 'analysis-limit' };

  const sample = content.subarray(0, sampledBytes);
  const view = new DataView(sample.buffer, sample.byteOffset, sample.byteLength);
  const short = (requiredBytes: number): FileTypeEvidence => ({
    ...blank,
    coverage: requiredBytes > content.byteLength ? 'unavailable-bytes' : 'analysis-limit',
  });

  for (const signature of SIGNATURES) {
    if (matches(sample, signature.bytes)) return { ...blank, family: signature.family };
  }

  if (matches(sample, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])
    || matches(sample, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0])
    || matches(sample, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 1, 0])) {
    return { ...blank, archiveHint: 'unsupported' };
  }

  if (matches(sample, [0x4d, 0x5a])) {
    if (sampledBytes < 64) return short(64);
    const offset = view.getUint32(0x3c, true);
    if (offset < 64) return blank;
    if (offset + 4 > sampledBytes) return short(offset + 4);
    if (matches(sample, [0x50, 0x45, 0x00, 0x00], offset)) return { ...blank, family: 'pe' };
  }

  // Only inspect the first ZIP local header. The filename and extra fields are variable-length.
  if (matches(sample, [0x50, 0x4b, 0x03, 0x04])) {
    if (sampledBytes < 30) return { ...short(30), archiveHint: 'zip' };
    const filenameLength = view.getUint16(26, true);
    const headerLength = 30 + filenameLength + view.getUint16(28, true);
    if (!filenameLength) return { ...blank, archiveHint: 'zip' };
    if (headerLength > sampledBytes) return { ...short(headerLength), archiveHint: 'zip' };
    return { ...blank, family: 'zip', zipFirstEntryEncrypted: Boolean(view.getUint16(6, true) & 1) };
  }

  if (matches(sample, [0x50, 0x4b, 0x05, 0x06])) {
    if (sampledBytes < 22) return short(22);
    const headerLength = 22 + view.getUint16(20, true);
    if (headerLength > sampledBytes) return short(headerLength);
    if (view.getUint32(4) === 0 && view.getUint32(8) === 0
      && view.getUint32(12) === 0 && view.getUint32(16) === 0) {
      return { ...blank, family: 'zip' };
    }
  }

  const partial = SIGNATURES.find(({ bytes }) => sampledBytes < bytes.length
    && matches(sample, bytes.slice(0, sampledBytes)));
  return partial ? short(partial.bytes.length) : blank;
}
