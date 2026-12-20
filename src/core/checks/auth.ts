import { matchesAuthservId, parseAuthResultsValue } from '../parse/auth-results';
import { findEntryIndex } from '../parse/received';
import type { AuthResults, Check, ParsedMail, Signal } from '../types';
import { registrableDomain } from '../util/domain';
import { isNtuDomain } from '../util/ntu';

/**
 * SPF / DKIM / DMARC. Owner: @markchang323
 *
 * Use mail.auth for the trusted result written by an NTU server (docs/SPEC.md Q3).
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

function spfMailFromDomain(auth: AuthResults, returnPath: string | null): string {
  const m = /spf\s*=\s*[a-z]+[^;]*?smtp\.mailfrom\s*=\s*([^\s;]+)/i.exec(auth.raw);
  const value = m?.[1] ?? returnPath ?? '';
  return (value.replace(/[<>]/g, '').split('@').pop() ?? '').toLowerCase();
}

const sameOrg = (a: string, b: string) => a !== '' && b !== '' && registrableDomain(a) === registrableDomain(b);

export function isMissingAuthWarning(signal: Signal): boolean {
  return signal.id === 'auth.page-only' || signal.id === 'auth.no-gateway-result';
}

function forgedNtuResult(mail: ParsedMail, entry: number, trustedIds: string[]): string | null {
  for (const h of mail.headers.slice(entry)) {
    if (h.key !== 'authentication-results') continue;
    const id = parseAuthResultsValue(h.value).authservId;
    if (trustedIds.some((p) => matchesAuthservId(id, p))) return id;
  }
  return null;
}

export const checkAuth: Check = (mail, ctx) => {
  const auth = mail.auth;
  const signals: Signal[] = [];
  const entry = findEntryIndex(mail.headers, ctx.config.internalNetworks);
  const external = entry < mail.headers.length;

  const forged = mail.source === 'eml' ? forgedNtuResult(mail, entry, ctx.config.trustedAuthservIds) : null;
  if (forged) {
    signals.push({
      id: 'auth.forged-results',
      category: 'auth',
      points: 5,
      title: '信裡有偽造的寄件驗證結果：假裝是臺大收信伺服器寫的，其實是寄件者自己加的',
      evidence: `Authentication-Results: ${forged}（不在臺大伺服器寫的範圍內）`,
    });
  }

  if (!auth) {
    if (forged) return signals;
    if (mail.source === 'dom') {
      signals.push({
        id: 'auth.page-only',
        category: 'auth',
        points: 0,
        title: '無法下載原始信件，只能從畫面讀取，所以無法驗證寄件者',
      });
    } else if (external) {
      signals.push({
        id: 'auth.no-gateway-result',
        category: 'auth',
        points: 0,
        title: '信從校外寄來，但臺大收信伺服器沒有留下 SPF / DKIM / DMARC 驗證結果',
      });
    }
    return signals;
  }

  const fromDomain = mail.from?.domain ?? '';
  if (!fromDomain) return signals;
  const shown = mail.from!.address;

  const dkimAligned = auth.dkim === 'pass' && auth.dkimDomains.some((d) => sameOrg(d, fromDomain));
  const spfAligned = auth.spf === 'pass' && sameOrg(spfMailFromDomain(auth, mail.returnPath), fromDomain);
  const fromIsNtu = isNtuDomain(fromDomain);

  if (fromIsNtu && external && auth.dmarc !== 'pass' && !dkimAligned && !spfAligned) {
    signals.push({
      id: 'auth.ntu-domain-spoofed',
      category: 'auth',
      points: 5,
      title: '寄件者自稱臺大網域，但信是從校外寄來且沒有通過驗證，寄件者很可能是偽造的',
      evidence: `${shown}（DMARC=${auth.dmarc}, SPF=${auth.spf}, DKIM=${auth.dkim}）`,
    });
    return signals;
  }

  if (fromIsNtu && (auth.smtpAuth === 'pass' || auth.dmarc === 'pass' || dkimAligned)) {
    signals.push({
      id: 'auth.ntu-verified',
      category: 'auth',
      points: -1,
      title: '寄件者通過臺大郵件伺服器的驗證',
      evidence: auth.smtpAuth === 'pass' ? `${shown}（校內寄件，已登入寄信）` : `${shown}（DMARC=${auth.dmarc}）`,
    });
    return signals;
  }

  if (!external) return signals;

  if (auth.dmarc === 'fail') {
    signals.push({
      id: 'auth.dmarc-fail',
      category: 'auth',
      points: 3,
      title: '寄件網域的 DMARC 驗證失敗，寄件者可能是偽造的',
      evidence: `${shown}（SPF=${auth.spf}, DKIM=${auth.dkim}）`,
    });
    return signals;
  }

  if (auth.spf === 'fail' || auth.spf === 'softfail') {
    const hard = auth.spf === 'fail';
    signals.push({
      id: hard ? 'auth.spf-fail' : 'auth.spf-softfail',
      category: 'auth',
      points: hard ? 2 : 1,
      title: hard ? 'SPF 驗證失敗：寄信的伺服器沒有被授權代表這個網域寄信' : 'SPF 驗證不完全通過（softfail）',
      evidence: spfMailFromDomain(auth, mail.returnPath) || undefined,
    });
  }

  if (auth.dkim === 'fail') {
    signals.push({
      id: 'auth.dkim-fail',
      category: 'auth',
      points: 1,
      title: 'DKIM 簽章驗證失敗：信件內容可能在途中被修改，或簽章是偽造的',
    });
  }

  if (auth.dmarc !== 'pass' && (auth.spf === 'pass' || auth.dkim === 'pass') && !dkimAligned && !spfAligned) {
    const passed = [...auth.dkimDomains, ...(auth.spf === 'pass' ? [spfMailFromDomain(auth, mail.returnPath)] : [])]
      .filter((d) => d !== '');
    signals.push({
      id: 'auth.not-aligned',
      category: 'auth',
      points: 2,
      title: '通過驗證的是另一個網域，不是寄件者顯示的網域',
      evidence: `From: ${fromDomain} / 通過驗證: ${[...new Set(passed)].join(', ') || '（無）'}`,
    });
  }

  const nothing = (s: string) => s === 'none' || s === 'neutral' || s === 'unknown';
  if (nothing(auth.spf) && nothing(auth.dkim) && nothing(auth.dmarc)) {
    signals.push({
      id: 'auth.none',
      category: 'auth',
      points: 1,
      title: '寄件網域沒有任何寄件驗證（SPF / DKIM / DMARC 都沒有）',
      evidence: fromDomain,
    });
  }

  return signals;
};
