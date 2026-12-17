import type { Check, Signal } from '../types';
import { registrableDomain } from '../util/domain';

/**
 * Sender: display-name impersonation and lookalike domains. Owner: @Kiwiiiii
 *
 * TODO:
 * - Display name contains an NTU name (brandNames in data/ntu.json) but the sending
 *   domain is not an NTU domain, e.g. "臺大計算機中心 NTU CC" <xxx@gmail.com>
 * - Lookalike domains that resemble NTU's, e.g. ntu-edu.tw, ntu.edu.tw.xyz.com, ntuu.edu.tw
 * - User-defined allow / block domains (ctx.config.userAllowDomains / userBlockDomains)
 */
export const checkSender: Check = (mail) => {
  const signals: Signal[] = [];
  const from = mail.from;
  if (!from) return signals;

  // Example rule: Reply-To and From belong to different organizations
  const fromOrg = registrableDomain(from.domain);
  const mismatched = mail.replyTo.find((r) => r.domain && registrableDomain(r.domain) !== fromOrg);
  if (mismatched) {
    signals.push({
      id: 'sender.reply-to-mismatch',
      category: 'sender',
      points: 2,
      title: '回覆信件會寄到另一個網域，不是寄件者的網域',
      evidence: `From: ${from.address} / Reply-To: ${mismatched.address}`,
    });
  }

  return signals;
};
