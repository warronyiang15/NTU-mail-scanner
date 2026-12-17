import type { Check } from '../types';

/**
 * Body wording (mainly Chinese). Owner: @markchang323
 *
 * Available data: mail.subject, mail.text (HTML mails are already converted to plain text)
 *
 * TODO:
 * - Urgency: "24 小時內", "立即", "否則將停用"
 * - Requests for credentials / codes: "請輸入密碼", "驗證您的帳號"
 * - Common NTU lures: account expiry, mailbox quota full, salary / scholarship changes
 * - Keep keyword lists as JSON under src/core/data/
 */
export const checkContent: Check = () => {
  return [];
};
