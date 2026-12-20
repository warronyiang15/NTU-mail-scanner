import { createUrlPrivacyInspector } from './util/url-privacy';
import { inspectHtml, type MailWithHtml } from './parse/html';
import { MAX_HTML_ITEMS, hasLinkAnalysisLimit } from './parse/html-limits';
import { classifyTarget } from './util/target';
import { parseAttachmentFilename } from './util/filename';
import type { Analysis } from './engine';
import type { ArchiveFinding } from './checks/attachments';

/** Only this bounded, inert subset of the parsed message may cross into the popup. */
export interface PreviewContent {
  text: string;
  alternateText?: string;
  mimeConflict?: boolean;
  hosts: string[];
  domains?: Analysis['domains'];
  filenames: string[];
  attachmentSuffixes?: string[];
  attachmentNotes?: string[][];
  archiveFindings?: ArchiveFinding[][];
  disabled?: Analysis['disabled'];
  partial: boolean;
  truncated: boolean;
}

const MAX_TEXT = 4000;
const MAX_ITEMS = 20;
export const MIME_UNAVAILABLE = '無法比較版本，未能確認完整的純文字與 HTML 內文。';

const archiveNotices = {
  complete: '僅檢查壓縮檔目錄，未檢查檔案內容',
  incomplete: '壓縮檔資料不足或格式異常，無法完整檢查目錄',
  conflict: 'ZIP 目錄與檔頭資訊衝突或有重複項目，檢查不完整',
  unsupported: '不支援此壓縮格式或編碼，無法完整檢查目錄',
  limit: '已達壓縮檔檢查上限，部分項目未檢查',
};

export function containerNotice(item: Analysis['attachments'][number]): string {
  if (item.archive) {
    const notice = archiveNotices[item.archive.status];
    return item.archive.nested ? notice + '。未檢查內層封裝檔案。' : notice;
  }
  return item.embeddedContentUninspected ? '未檢查封裝檔案的內部內容' : '';
}

export function attachmentNotes(item: Analysis['attachments'][number]): string[] {
  const notes = item.signals.filter(s => !s.member && s.id !== 'attachment.archive-conflict')
    .map(s => (s.id === 'attachment.signature-mismatch' && s.evidence
      ? s.title + '（' + s.evidence + '）' : s.title).slice(0, 160));
  const notice = containerNotice(item);
  if (notice) notes.push(notice);
  if (item.archive?.checked) notes.push(`已核對 ${item.archive.checked} 個目錄項目`);
  if (item.htmlStatus === 'limit') notes.push('已達 HTML 附件檢查上限，部分內容未檢查');
  if (item.htmlStatus === 'incomplete') notes.push('無法完整檢查此 HTML 附件');
  if (item.htmlStatus === 'unsupported') notes.push('無法解讀 HTML 附件的文字編碼');
  return notes;
}

export function buildPreview(mail: MailWithHtml, partial: boolean, analysis?: Analysis): PreviewContent {
  const html = mail.htmlInfo ?? (mail.html ? inspectHtml(mail.html) : undefined);
  const plain = mail.text.trim();
  let text = plain || html?.text || '';
  // The two excerpts can differ in formatting. This is not proof of a MIME conflict.
  let alternate = html?.text && html.text !== text ? html.text : undefined;
  const pair = mail.alternatives;
  const mimeConflict = analysis?.verdict.signals.some(s => s.id.startsWith('content.mime-'));
  if (mimeConflict && pair && pair !== 'unavailable') {
    text = pair.plain.trim();
    alternate = (pair.html === mail.html && html ? html : inspectHtml(pair.html)).text;
  }
  const hosts = new Set<string>();
  let truncated = mail.attachments.length > MAX_ITEMS || (analysis?.domains.length ?? 0) > MAX_ITEMS;
  const linksEnabled = !analysis?.disabled.includes('link');
  for (const { href } of linksEnabled ? mail.links.slice(0, MAX_HTML_ITEMS) : []) {
    const { host } = classifyTarget(href);
    if (!host) continue;
    if (host.length > 253) {
      truncated = true;
      continue;
    }
    hosts.add(host);
    if (hosts.size > MAX_ITEMS) {
      truncated = true;
      break;
    }
  }

  const items = analysis?.attachments.slice(0, MAX_ITEMS);
  const attachmentSuffixes: string[] = [];
  const filenames = mail.attachments.slice(0, MAX_ITEMS).map(({ filename }, i) => {
    const item = items?.[i];
    if (item) {
      truncated ||= item.nameTruncated;
      attachmentSuffixes.push(item.suffix);
      return item.name;
    }
    const parsed = parseAttachmentFilename(filename);
    truncated ||= parsed.displayTruncated;
    attachmentSuffixes.push(parsed.displaySuffix);
    return parsed.displayName;
  });
  const inspectUrl = createUrlPrivacyInspector(mail.to.slice(0, MAX_HTML_ITEMS).map(recipient => recipient.address));
  const excerpt = (s: string) => {
    truncated ||= s.length > MAX_TEXT;
    return s.slice(0, MAX_TEXT).replace(/[\ud800-\udbff]$/, '')
      .replace(/(?:https?:)?\/\/[^\s<>"'）」』，。]+/gi, raw => {
        const { tracking, personal } = inspectUrl(raw);
        if (!tracking && !personal && !/[?#@]/.test(raw)) return raw;
        const { host } = classifyTarget(raw);
        return host ? '〔' + host + '，網址細節已隱藏〕' : '〔網址已隱藏〕';
      });
  };
  return {
    text: excerpt(text),
    ...(mimeConflict ? { mimeConflict: true } : {}),
    ...(alternate !== undefined ? { alternateText: excerpt(alternate) } : {}),
    hosts: [...hosts].slice(0, MAX_ITEMS),
    ...(analysis?.domains.length ? { domains: analysis.domains.slice(0, MAX_ITEMS) } : {}),
    filenames,
    ...(filenames.length ? { attachmentSuffixes } : {}),
    ...(items?.length ? { attachmentNotes: items.map(attachmentNotes) } : {}),
    ...(items?.some(item => item.archive?.findings.length)
      ? { archiveFindings: items.map(item => item.archive?.findings ?? []) } : {}),
    ...(analysis?.disabled.length ? { disabled: analysis.disabled } : {}),
    partial: partial || !!analysis?.coverage.length || !!mail.sourceCapped || !!html?.limited || (linksEnabled && hasLinkAnalysisLimit(mail.links)),
    truncated,
  };
}
