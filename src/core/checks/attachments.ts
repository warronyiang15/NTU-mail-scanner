import type { Attachment, Check, Signal } from '../types';
import {
  getAttachmentExtension, getAttachmentMime, MAX_ATTACHMENT_MIME_LENGTH, type AttachmentExtension,
} from '../util/attachment-catalog';
import {
  detectFileType, FILE_TYPE_LABELS, MAX_ATTACHMENT_SAMPLE_BYTES, MAX_ATTACHMENTS, type AttachmentCoverage,
} from '../util/file-type';
import { parseAttachmentFilename } from '../util/filename';

interface AttachmentInspection {
  signals: Signal[];
  coverage: AttachmentCoverage[];
  items: { name: string; suffix: string; nameTruncated: boolean; signals: Signal[]; embeddedContentUninspected: boolean }[];
}

function finding(id: string, points: number, title: string, evidence: string, attachmentSuffix = '') {
  return { id: 'attachment.' + id, category: 'attachment' as const, points, title, evidence,
    ...(attachmentSuffix ? { attachmentSuffix } : {}) };
}

function typeFinding(type: AttachmentExtension, source: 'suffix' | 'mime', name: string, suffix: string) {
  if (type.rule === 'executable') {
    const declaration = source === 'suffix' ? '附件副檔名' : '附件宣告類型';
    return finding(type.rule, type.points, `${declaration}標示為 ${type.label}（.${type.extension}）`, name, suffix);
  }
  if (type.rule === 'macro-capable') {
    return finding(type.rule, type.points, '附件格式支援巨集', name, suffix);
  }
  if (type.rule === 'html') {
    return finding(type.rule, type.points, '附件標示為 HTML 或 XHTML', name, suffix);
  }
}

export function inspectAttachments(attachments: readonly Attachment[]): AttachmentInspection {
  const findings = new Map<string, Signal>();
  const coverage = new Set<AttachmentCoverage>();
  const items: AttachmentInspection['items'] = [];
  let remainingBytes = MAX_ATTACHMENT_SAMPLE_BYTES;
  if (attachments.length > MAX_ATTACHMENTS) coverage.add('analysis-limit');

  for (const attachment of attachments.slice(0, MAX_ATTACHMENTS)) {
    const filename = parseAttachmentFilename(attachment.filename);
    const { displayName: name, displaySuffix: suffix, flags } = filename;
    const extension = getAttachmentExtension(filename.suffix);
    const mime = getAttachmentMime(attachment.mimeType);
    const signature = detectFileType(attachment.content, remainingBytes);
    remainingBytes -= signature.sampledBytes;
    if (filename.limited || attachment.mimeType.length > MAX_ATTACHMENT_MIME_LENGTH) coverage.add('analysis-limit');
    if (signature.coverage) coverage.add(signature.coverage);
    if (attachment.content && attachment.content.byteLength < attachment.size) coverage.add('unavailable-bytes');

    const fileFindings = new Map<string, Signal>();
    const add = (signal: Signal | undefined) => {
      if (!signal) return;
      if (!fileFindings.has(signal.id)) fileFindings.set(signal.id, signal);
      if (!findings.has(signal.id)) findings.set(signal.id, signal);
    };

    if (extension) add(typeFinding(extension, 'suffix', name, suffix));
    if (mime) add(typeFinding(mime.type, 'mime', name, suffix));
    if (extension?.rule && filename.precedingSuffixes.some(part => getAttachmentExtension(part)?.disguiseTarget)) {
      add(finding('double-extension', 3, '多重副檔名可能掩飾檔案類型', name, suffix));
    }
    if (flags.bidiOverride) {
      add(finding('bidi-name', 3, '檔名含有可能掩飾副檔名的文字方向覆寫字元', name, suffix));
    } else if (filename.suffix && (flags.invisibleInSuffix || flags.trailingPadding)) {
      add(finding('hidden-suffix', 2, '附件副檔名可能被隱藏字元、尾端空白或句點掩飾', name, suffix));
    }

    const { family } = signature;
    if (family === 'pe') {
      add(finding('executable', 5, '附件檔頭符合 Windows 執行檔', name, suffix));
    }
    if (family) {
      const declaration = extension && !extension.compatible.includes(family)
        ? `副檔名 .${extension.extension}`
        : mime && !mime.type.compatible.includes(family) ? `宣告 MIME ${mime.mime}` : '';
      if (declaration) {
        add(finding('signature-mismatch', 3, '附件檔頭與標示類型不一致',
          `${declaration}，檔頭符合 ${FILE_TYPE_LABELS[family]}`));
      }
    } else if (!signature.coverage && (extension?.extension === 'zip' || mime?.type.extension === 'zip')) {
      coverage.add('unavailable-bytes');
    }
    if (signature.zipFirstEntryEncrypted) {
      add(finding('encrypted-zip', 3, 'ZIP 第一個檔案項目設有加密旗標', name, suffix));
    }

    items.push({
      name,
      suffix,
      nameTruncated: filename.displayTruncated,
      signals: [...fileFindings.values()],
      embeddedContentUninspected: family === 'zip' || !!extension?.embedded || !!mime?.type.embedded,
    });
  }

  return { signals: [...findings.values()], coverage: [...coverage], items };
}

export const checkAttachments: Check = ({ attachments }) => inspectAttachments(attachments).signals;
