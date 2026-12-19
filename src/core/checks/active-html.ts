import { inspectHtml, type MailWithHtml } from '../parse/html';
import type { Check } from '../types';

/** A source-level warning only. The WebMail renderer may already have stripped these elements. */
export const checkActiveHtml: Check = (mail: MailWithHtml) => {
  if (!mail.html || !(mail.htmlInfo ?? inspectHtml(mail.html)).active) return [];
  return [{
    id: 'content.active-html',
    category: 'content',
    points: 6,
    title: '信件含有可疑的 HTML 標記，建議僅使用純文字預覽',
  }];
};
