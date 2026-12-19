import { inspectHtml, type MailWithHtml } from './parse/html';
import { MAX_HTML_ITEMS } from './parse/html-limits';
import { hasLinkAnalysisLimit } from './checks/links';
import { classifyTarget } from './util/target';
import type { Analysis } from './engine';

/** Only this bounded, inert subset of the parsed message may cross into the popup. */
export interface PreviewContent {
  text: string;
  alternateText?: string;
  hosts: string[];
  filenames: string[];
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
  let truncated = mail.attachments.length > MAX_ITEMS;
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
  const filenames = mail.attachments.slice(0, MAX_ITEMS).map(({ filename }, i) => {
    if (items?.[i]) {
      if (filename.length > 160) truncated = true;
      return items[i].name;
    }
    const name = filename.split(/[\\/]/).pop()?.replace(/[\p{Bidi_Control}\p{Cc}]/gu, '').trim() || '（無檔名）';
    if (name.length <= 160) return name;
    truncated = true;
    return name.slice(0, 119) + '…' + name.slice(-40);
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
    filenames,
    ...(items?.length ? { attachmentNotes: items.map(attachmentNotes) } : {}),
    ...(analysis?.disabled.length ? { disabled: analysis.disabled } : {}),
    partial: partial || !!html?.limited || (linksEnabled && hasLinkAnalysisLimit(mail.links)),
    truncated,
  };
}
