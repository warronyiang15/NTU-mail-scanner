import type { Config } from './types';
import type { Policy } from '../reputation/types';
import type { LlmPolicy } from '../llm/types';

export interface ScanPolicy {
  vt?: Policy;
  llm?: LlmPolicy;
  linkScan: boolean;
  attachmentScan: boolean;
}

export const DEFAULT_POLICY: ScanPolicy = { linkScan: true, attachmentScan: true };

export function samePolicy(a: ScanPolicy, b: ScanPolicy) {
  return a.linkScan === b.linkScan && a.attachmentScan === b.attachmentScan &&
    a.vt?.revision === b.vt?.revision && a.vt?.ready === b.vt?.ready &&
    a.llm?.revision === b.llm?.revision && a.llm?.ready === b.llm?.ready;
}

export const DEFAULT_CONFIG: Config = {
  // Any NTU server. This is safe because only Authentication-Results written above the point
  // where the mail entered NTU are considered (see pickTrustedAuthResults and docs/SPEC.md Q3).
  // Seen on 2026-12-17: mailgw2.ntu.edu.tw (external mail), mx1.cool.ntu.edu.tw (NTU COOL).
  trustedAuthservIds: ['.ntu.edu.tw'],
  // NTU's IPv4 block. All NTU mail servers seen so far are inside it
  // (msa, mailgw1 140.112.254.33, mailgw2 140.112.254.34, mx1.cool 140.112.168.82).
  internalNetworks: ['140.112.0.0/16'],
  userAllowDomains: [],
  userBlockDomains: [],
};
