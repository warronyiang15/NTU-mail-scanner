import { inspectHtml, type MailWithHtml } from './parse/html';
import { MAX_HTML_ITEMS, hasLinkAnalysisLimit } from './parse/html-limits';
import { classifyTarget } from './util/target';
import { parseAttachmentFilename } from './util/filename';
import type { Analysis } from './engine';

/** Only this bounded, inert subset of the parsed message may cross into the popup. */
export interface PreviewContent {
  text: string;
  alternateText?: string;
  hosts: string[];
  domains?: Analysis['domains'];
  filenames: string[];
  attachmentSuffixes?: string[];
  attachmentNotes?: string[][];
  disabled?: Analysis['disabled'];
  partial: boolean;
  truncated: boolean;
}

const MAX_TEXT = 4000;
const MAX_ITEMS = 20;

export const EMBEDDED_NOTICE = '未檢查封裝檔案的內部內容';

export function attachmentNotes(item: Analysis['attachments'][number]): string[] {
  const notes = item.signals.map(s => (s.id === 'attachment.signature-mismatch' && s.evidence
    ? s.title + '（' + s.evidence + '）' : s.title).slice(0, 160));
  if (item.embeddedContentUninspected) notes.push(EMBEDDED_NOTICE);
  return notes;
}

export function buildPreview(mail: MailWithHtml, partial: boolean, analysis?: Analysis): PreviewContent {
  const html = mail.htmlInfo ?? (mail.html ? inspectHtml(mail.html) : undefined);
  const plain = mail.text.trim();
  const text = plain || html?.text || '';
  // The two excerpts can differ in formatting. This is not proof of a MIME conflict.
  const alternate = html?.text && html.text !== text ? html.text : undefined;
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
  const excerpt = (s: string) => {
    if (s.length <= MAX_TEXT) return s;
    truncated = true;
    return s.slice(0, MAX_TEXT).replace(/[\ud800-\udbff]$/, '');
  };
  return {
    text: excerpt(text),
    ...(alternate ? { alternateText: excerpt(alternate) } : {}),
    hosts: [...hosts].slice(0, MAX_ITEMS),
    ...(analysis?.domains.length ? { domains: analysis.domains.slice(0, MAX_ITEMS) } : {}),
    filenames,
    ...(filenames.length ? { attachmentSuffixes } : {}),
    ...(items?.length ? { attachmentNotes: items.map(attachmentNotes) } : {}),
    ...(analysis?.disabled.length ? { disabled: analysis.disabled } : {}),
    partial: partial || !!html?.limited || (linksEnabled && hasLinkAnalysisLimit(mail.links)),
    truncated,
  };
}
