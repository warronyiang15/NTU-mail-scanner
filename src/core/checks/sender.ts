import ntu from '../data/ntu.json';
import type { Check, Signal } from '../types';
import { registrableDomain } from '../util/domain';
import { findNtuBrand, inDomainList, isNtuRelatedDomain, ntuLookalike, type Lookalike } from '../util/ntu';

/**
 * Sender: display-name impersonation and lookalike domains. Owner: @Kiwiiiii
 *
 * Covers mails that claim to be NTU without coming from NTU. A forged From that really says
 * "@ntu.edu.tw" is checked by auth.ts (DMARC), not here.
 * Background and examples: docs/SPEC.md Q8.
 */

const LOOKALIKE_TEXT: Record<Lookalike['kind'], string> = {
  embedded: '把臺大網域放在別的網域前面',
  mimic: '只差在符號或外形相似的字',
  typo: '只差一個字',
  keyword: '網域裡夾帶 ntu',
};

/** Email addresses written inside a display name, e.g. "noreply@ntu.edu.tw" <evil@gmail.com> */
const ADDRESS_IN_NAME = /[a-z0-9._%+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi;

function domainOfPath(returnPath: string | null): string {
  const m = /@([^>\s]+)>?\s*$/.exec(returnPath ?? '');
  return m ? m[1]!.toLowerCase() : '';
}

export const checkSender: Check = (mail, ctx) => {
  const signals: Signal[] = [];
  const from = mail.from;
  if (!from?.domain) return signals;
  const { userAllowDomains, userBlockDomains } = ctx.config;

  if (inDomainList(from.domain, userBlockDomains)) {
    signals.push({
      id: 'sender.user-blocked',
      category: 'sender',
      points: 5,
      title: '寄件網域在你的封鎖清單裡',
      evidence: from.address,
    });
    return signals;
  }
  if (inDomainList(from.domain, userAllowDomains)) return signals; // trusted by the user

  const fromOrg = registrableDomain(from.domain);
  const fromIsNtu = isNtuRelatedDomain(from.domain);
  const shown = from.name ? `${from.name} <${from.address}>` : from.address;

  // 1. The sending domain imitates NTU's
  const look = ntuLookalike(from.domain);
  if (look && look.kind !== 'keyword') {
    signals.push({
      id: 'sender.lookalike-domain',
      category: 'sender',
      points: 5,
      title: `寄件網域假裝成臺大網域（${LOOKALIKE_TEXT[look.kind]}）`,
      evidence: `${from.domain}（真正的臺大網域是 ${look.target}）`,
    });
  } else if (look) {
    signals.push({
      id: 'sender.ntu-keyword-domain',
      category: 'sender',
      points: 2,
      title: '寄件網域裡有「ntu」，但不是臺大網域',
      evidence: from.domain,
    });
  }

  // 2. The display name claims to be NTU, but the mail is not from an NTU domain
  const brand = findNtuBrand(from.name);
  if (brand && !fromIsNtu && !inDomainList(from.domain, ntu.otherOrgDomains)) {
    signals.push({
      id: 'sender.display-name-impersonation',
      category: 'sender',
      points: 3,
      title: '寄件者名稱自稱臺大，但不是從臺大網域寄出',
      evidence: shown,
    });
  }

  // 3. The display name contains an address of another domain
  for (const m of from.name.matchAll(ADDRESS_IN_NAME)) {
    if (registrableDomain(m[1]!) !== fromOrg) {
      signals.push({
        id: 'sender.display-name-address',
        category: 'sender',
        points: 3,
        title: '寄件者名稱裡寫了另一個信箱地址，和真正的寄件地址不同',
        evidence: shown,
      });
      break;
    }
  }

  // 4. Reply-To or Return-Path imitates NTU (only when it is not already the From domain)
  const others = [...mail.replyTo.map((r) => r.domain), domainOfPath(mail.returnPath)];
  const otherLook = others.find((d) => d && registrableDomain(d) !== fromOrg && ntuLookalike(d));
  if (otherLook) {
    signals.push({
      id: 'sender.lookalike-reply-path',
      category: 'sender',
      points: 3,
      title: '回覆或退信地址的網域假裝成臺大網域',
      evidence: otherLook,
    });
  }

  // 5. Reply-To and From belong to different organizations (common in newsletters, so only +1)
  const mismatched = mail.replyTo.find((r) => r.domain && registrableDomain(r.domain) !== fromOrg);
  if (mismatched) {
    signals.push({
      id: 'sender.reply-to-mismatch',
      category: 'sender',
      points: 1,
      title: '回覆信件會寄到另一個網域，不是寄件者的網域',
      evidence: `From: ${from.address} / Reply-To: ${mismatched.address}`,
    });
  }

  return signals;
};
