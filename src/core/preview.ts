import { inspectHtml, type MailWithHtml } from './parse/html';
import { MAX_HTML_ITEMS } from './parse/html-limits';
import { hasLinkAnalysisLimit } from './checks/links';
import { classifyTarget } from './util/target';

/** Only this bounded, inert subset of the parsed message may cross into the popup. */
export interface PreviewContent {
  text: string;
  alternateText?: string;
  hosts: string[];
  filenames: string[];
  partial: boolean;
  truncated: boolean;
}

const MAX_TEXT = 4000;
const MAX_ITEMS = 20;

export function buildPreview(mail: MailWithHtml, partial: boolean): PreviewContent {
  const html = mail.htmlInfo ?? (mail.html ? inspectHtml(mail.html) : undefined);
  const plain = mail.text.trim();
  const text = plain || html?.text || '';
  // The two excerpts can differ in formatting. This is not proof of a MIME conflict.
  const alternate = html?.text && html.text !== text ? html.text : undefined;
  const hosts = new Set<string>();
  let truncated = mail.attachments.length > MAX_ITEMS;
  for (const { href } of mail.links.slice(0, MAX_HTML_ITEMS)) {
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

  const filenames = mail.attachments.slice(0, MAX_ITEMS).map(({ filename }) => {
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
    partial: partial || !!html?.limited || hasLinkAnalysisLimit(mail.links),
    truncated,
  };
}
