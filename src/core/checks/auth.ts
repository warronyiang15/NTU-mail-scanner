import type { Check } from '../types';

/**
 * SPF / DKIM / DMARC. Owner: @markchang323
 *
 * Use only mail.auth: it is already filtered down to a result written by an NTU server
 * (docs/SPEC.md Q3). mail.auth === null means there is no trusted result: return [] and the UI
 * will show "sender not verified" on its own.
 *
 * Two real shapes (statuses are lowercased; spf is already the smtp.mailfrom result):
 * - External mail, checked by the gateway:
 *     mailgw2.ntu.edu.tw; spf=Pass smtp.mailfrom=...; dkim=pass header.i=@trapa.tw; dmarc=pass d=trapa.tw
 *   → spf / dkim / dmarc are set, smtpAuth is 'none'
 * - Internal mail (e.g. NTU COOL), never checked by the gateway:
 *     mx1.cool.ntu.edu.tw; auth=pass smtp.mailfrom=ntu-cool@cool.ntu.edu.tw
 *   → smtpAuth is 'pass', spf / dkim / dmarc are 'none' (that is normal, not suspicious)
 *
 * TODO:
 * - dmarc = fail → high points (NTU's own DMARC policy is p=none, but fail is still suspicious)
 * - spf / dkim fail
 * - DKIM passes but the signing domain (mail.auth.dkimDomains) does not match the From domain
 * - All pass → no negative points (decided 2026-12-19, docs/SPEC.md Q2): a lookalike domain such as
 *   ntu-edu.tw passes all three, and a negative score would cancel the sender check's points.
 *   If needed, give a small negative only when the From domain itself is NTU's.
 */
export const checkAuth: Check = () => {
  return [];
};
