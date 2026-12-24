import { inspectHtml, type MailWithHtml } from '../parse/html';
import type { Check, Signal } from '../types';

const ACTIVE_HTML_ID = 'content.active-html';
export const UNSAFE_HTML_EVENT_HANDLER_ID = 'content.unsafe-html-event-handler';

export function isHtmlWarning(signal: Signal): boolean {
  return signal.id === ACTIVE_HTML_ID || signal.id === UNSAFE_HTML_EVENT_HANDLER_ID;
}

/** A source-level warning only. The WebMail renderer may already have stripped these elements. */
export const checkActiveHtml: Check = (mail: MailWithHtml) => {
  if (!mail.html) return [];
  const { activeMarkup, unsafeEventHandler } = mail.htmlInfo ?? inspectHtml(mail.html);
  if (!activeMarkup) return [];
  if (unsafeEventHandler) return [{
    id: UNSAFE_HTML_EVENT_HANDLER_ID,
    category: 'content',
    points: 9,
    title: '信件的異常 HTML 屬性可能觸發跨站指令碼攻擊（XSS），建議僅使用純文字預覽',
    evidence: activeMarkup,
  }];
  return [{
    id: ACTIVE_HTML_ID,
    category: 'content',
    points: 6,
    title: '信件含有可疑的 HTML 標記，建議僅使用純文字預覽',
    evidence: activeMarkup,
  }];
};
