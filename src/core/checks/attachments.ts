import type { Attachment, Check, Signal } from '../types';
import type { MailWithHtml } from '../parse/html';
import { declaredCharset } from '../parse/mime-alternatives';
import {
  getAttachmentExtension, getAttachmentMime, MAX_ATTACHMENT_MIME_LENGTH, type AttachmentExtension,
} from '../util/attachment-catalog';
import {
  detectFileType, FILE_TYPE_LABELS, MAX_ATTACHMENT_SAMPLE_BYTES, MAX_ATTACHMENTS, type AttachmentCoverage,
} from '../util/file-type';
import { parseAttachmentFilename, type AttachmentFilename } from '../util/filename';
import { inspectZip, MAX_ARCHIVE_MEMBERS, MAX_ARCHIVE_METADATA_BYTES } from '../util/archive';
import { inspectHtmlAttachment, MAX_HTML_ATTACHMENT_BYTES } from '../util/html-attachment';

type ZipResult = ReturnType<typeof inspectZip>;
type HtmlStatus = ReturnType<typeof inspectHtmlAttachment>['status'];
type FileWithCharset = Attachment & { charset?: string };
type AttachmentSignal = Signal & { member?: boolean };
type AddFinding = (signal: AttachmentSignal | undefined) => void;

export interface ArchiveFinding {
  name: string;
  suffix: string;
  reasons: string[];
}

interface ArchiveSummary {
  status: ZipResult['status'];
  checked: number;
  findings: ArchiveFinding[];
  nested: boolean;
}

interface AttachmentInspection {
  signals: Signal[];
  coverage: AttachmentCoverage[];
  items: {
    name: string;
    suffix: string;
    nameTruncated: boolean;
    signals: AttachmentSignal[];
    embeddedContentUninspected: boolean;
    archive?: ArchiveSummary;
    htmlStatus?: HtmlStatus;
  }[];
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

function checkName(filename: AttachmentFilename, extension: AttachmentExtension | undefined, add: AddFinding) {
  const { displayName: name, displaySuffix: suffix, flags } = filename;
  if (extension) add(typeFinding(extension, 'suffix', name, suffix));
  if (extension?.rule && filename.precedingSuffixes.some(part => getAttachmentExtension(part)?.disguiseTarget)) {
    add(finding('double-extension', 3, '多重副檔名可能掩飾檔案類型', name, suffix));
  }
  if (flags.bidiOverride) {
    add(finding('bidi-name', 3, '檔名含有可能掩飾副檔名的文字方向覆寫字元', name, suffix));
  } else if (filename.suffix && (flags.invisibleInSuffix || flags.trailingPadding)) {
    add(finding('hidden-suffix', 2, '附件副檔名可能被隱藏字元、尾端空白或句點掩飾', name, suffix));
  }
}

function shortName(name: string) {
  return name.length <= 74 ? name : name.slice(0, 32).replace(/[\ud800-\udbff]$/, '') + '…'
    + name.slice(-41).replace(/^[\udc00-\udfff]/, '');
}

function checkMembers(
  zip: ZipResult, outer: string, index: number, add: AddFinding, coverage: Set<AttachmentCoverage>,
): ArchiveSummary {
  const summary: ArchiveSummary = { status: zip.status, checked: zip.members.length, findings: [], nested: false };
  if (zip.status === 'conflict') add(finding('archive-conflict', 0, 'ZIP 目錄與檔頭資訊衝突或有重複項目', outer));
  for (const member of zip.members) {
    if (member.directory && !member.traversal) continue;
    let end = member.name.length;
    if (member.directory) {
      while (end && (member.name[end - 1] === '/' || member.name[end - 1] === '\\')) end--;
    }
    const filename = parseAttachmentFilename(member.name.slice(0, end));
    const { displayName: name, displaySuffix: suffix } = filename;
    const reasons: string[] = [];
    const record: AddFinding = signal => {
      if (!signal) return;
      const title = signal.title.replace(/^附件/, '檔案');
      reasons.push(title);
      add({ ...signal, title: '壓縮檔內：' + title,
        evidence: `#${index + 1} ${shortName(outer)} › ${shortName(name)}`, member: true });
    };
    if (member.traversal) record(finding('archive-traversal', 0, '路徑可能指向解壓縮目錄以外的位置', name));
    if (!member.directory) {
      const extension = getAttachmentExtension(filename.suffix);
      checkName(filename, extension, record);
      if (member.encrypted) record(finding('encrypted-zip', 3, 'ZIP 項目設有加密旗標', name, suffix));
      if (extension?.group === 'archive' || extension?.group === 'disk-image') {
        summary.nested = true;
        reasons.push('內含另一個封裝檔案，未檢查其內容');
      }
    }
    if (filename.limited) {
      coverage.add('analysis-limit');
      reasons.push('項目名稱過長，無法完整檢查');
    }
    if (reasons.length) summary.findings.push({ name, suffix: member.directory ? '' : suffix, reasons });
  }
  return summary;
}

function sampleHtml(
  file: FileWithCharset, declared: boolean, signature: ReturnType<typeof detectFileType>,
  remainingBytes: number, sourceCapped: boolean,
) {
  if (!declared && (!file.content || signature.family || signature.archiveHint)) return;
  // Reuse the signature prefix and charge only the additional bytes in the HTML sample.
  const limit = Math.min(MAX_HTML_ATTACHMENT_BYTES, signature.sampledBytes + remainingBytes);
  const sample = file.content?.subarray(0, limit) ?? null;
  const charset = file.charset ?? declaredCharset(file.mimeType);
  const result = inspectHtmlAttachment(sample, declared, charset);
  if (!result.candidate) return;
  const extraBytes = Math.max(0, (sample?.length ?? 0) - signature.sampledBytes);
  let status = result.status;
  if (file.content && file.content.length > limit) status = 'limit';
  else if (status === 'complete' && (sourceCapped || !sample || sample.length < file.size)) status = 'incomplete';
  return { status, extraBytes, suspicious: result.suspicious };
}

function archiveKind(
  extension: AttachmentExtension | undefined, mime: AttachmentExtension | undefined,
  signature: ReturnType<typeof detectFileType>,
) {
  if (signature.archiveHint === 'unsupported') return 'unsupported';
  const type = extension ?? mime;
  if (type?.compatible.includes('zip') && type.extension !== 'zip') return null;
  if (signature.family === 'zip' || signature.archiveHint === 'zip'
    || extension?.extension === 'zip' || mime?.extension === 'zip') return 'zip';
  return extension?.group === 'archive' || mime?.group === 'archive' ? 'unsupported' : null;
}

export function inspectAttachments(attachments: readonly FileWithCharset[], sourceCapped = false): AttachmentInspection {
  const findings = new Map<string, Signal>();
  const coverage = new Set<AttachmentCoverage>();
  const items: AttachmentInspection['items'] = [];
  let remainingBytes = MAX_ATTACHMENT_SAMPLE_BYTES;
  if (attachments.length > MAX_ATTACHMENTS) coverage.add('analysis-limit');

  const files = attachments.slice(0, MAX_ATTACHMENTS);
  const signatures = files.map(attachment => {
    const signature = detectFileType(attachment.content, remainingBytes);
    remainingBytes -= signature.sampledBytes;
    return signature;
  });
  let membersLeft = MAX_ARCHIVE_MEMBERS;
  let metadataLeft = MAX_ARCHIVE_METADATA_BYTES;

  for (const [index, attachment] of files.entries()) {
    const filename = parseAttachmentFilename(attachment.filename);
    const { displayName: name, displaySuffix: suffix } = filename;
    const extension = getAttachmentExtension(filename.suffix);
    const mime = getAttachmentMime(attachment.mimeType);
    const signature = signatures[index]!;
    if (filename.limited || attachment.mimeType.length > MAX_ATTACHMENT_MIME_LENGTH) coverage.add('analysis-limit');
    if (signature.coverage) coverage.add(signature.coverage);
    if (attachment.content && attachment.content.byteLength < attachment.size) coverage.add('unavailable-bytes');

    const fileFindings = new Map<string, AttachmentSignal>();
    const add: AddFinding = signal => {
      if (!signal) return;
      if (!fileFindings.has(signal.id)) fileFindings.set(signal.id, signal);
      if (!findings.has(signal.id)) findings.set(signal.id, signal);
    };

    checkName(filename, extension, add);
    if (mime) add(typeFinding(mime.type, 'mime', name, suffix));

    const declared = extension?.rule === 'html' || mime?.type.rule === 'html';
    const html = sampleHtml(attachment, declared, signature, remainingBytes, sourceCapped);
    const htmlStatus = html?.status;
    if (html) {
      remainingBytes -= html.extraBytes;
      if (!declared) add(finding('html', 3, '附件內容符合 HTML 或 XHTML 文件格式', name, suffix));
      if (html.suspicious) {
        add(finding('html-smuggling', 3, 'HTML 附件含有產生及下載檔案的程式碼跡象', name, suffix));
      }
      if (htmlStatus === 'limit') coverage.add('analysis-limit');
      if (htmlStatus === 'unsupported') coverage.add('html-unsupported');
      if (htmlStatus === 'incomplete') coverage.add('unavailable-bytes');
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
    }

    const kind = archiveKind(extension, mime?.type, signature);
    let archive: ArchiveSummary | undefined;
    if (kind) {
      const { content, size } = attachment;
      if (kind === 'unsupported' || sourceCapped || !content?.length || content.length !== size) {
        archive = { status: kind === 'unsupported' ? 'unsupported' : 'incomplete', checked: 0, findings: [], nested: false };
      } else {
        const zip = inspectZip(content, membersLeft, Math.min(metadataLeft, remainingBytes));
        membersLeft -= zip.inspectedCount;
        metadataLeft -= zip.sampledBytes;
        remainingBytes -= zip.sampledBytes;
        archive = checkMembers(zip, name, index, add, coverage);
      }
      if (archive.status === 'limit') coverage.add('analysis-limit');
      else if (archive.status === 'incomplete') coverage.add('unavailable-bytes');
      else if (archive.status !== 'complete' || archive.nested) coverage.add('archive-incomplete');
    }
    if (signature.zipFirstEntryEncrypted) {
      add(finding('encrypted-zip', 3, 'ZIP 第一個檔案項目設有加密旗標', name, suffix));
    }

    items.push({
      name,
      suffix,
      nameTruncated: filename.displayTruncated,
      signals: [...fileFindings.values()],
      ...(archive ? { archive } : {}),
      ...(htmlStatus ? { htmlStatus } : {}),
      embeddedContentUninspected: !!archive || family === 'zip' || !!extension?.embedded || !!mime?.type.embedded,
    });
  }

  return { signals: [...findings.values()], coverage: [...coverage], items };
}

export const checkAttachments: Check = (mail: MailWithHtml) =>
  inspectAttachments(mail.attachments, mail.sourceCapped).signals;
