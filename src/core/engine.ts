import type { RawEmail } from 'postal-mime';
import { ALL_CHECKS } from './checks';
import { checkUrlPrivacy } from './checks/privacy';
import { checkLinks, inspectLinks } from './checks/links';
import { checkMimeConsistency, inspectMimeConsistency } from './checks/mime-consistency';
import { checkAttachments, inspectAttachments } from './checks/attachments';
import { DEFAULT_CONFIG, DEFAULT_POLICY, type ScanPolicy } from './config';
import { MAX_HTML_ITEMS } from './parse/html-limits';
import { inspectHtml, type MailWithHtml } from './parse/html';
import { parseEml } from './parse/mime';
import { scoreSignals } from './score';
import type { AttachmentCoverage } from './util/file-type';
import type { Check, Config, ParsedMail, Signal, Verdict } from './types';

export interface Analysis {
  verdict: Verdict;
  /** Reasons the analysis was incomplete. Never include mail contents or exceptions. */
  coverage: Array<AttachmentCoverage | 'source-cap' | 'dom-only' | 'check-error' | 'mime-unavailable'>;
  disabled: Array<'link' | 'attachment'>;
  domains: ReturnType<typeof inspectLinks>['domains'];
  attachments: ReturnType<typeof inspectAttachments>['items'];
}

export function analyzeMailDetailed(
  mail: MailWithHtml,
  config: Config = DEFAULT_CONFIG,
  checks: Check[] = ALL_CHECKS,
  policy: ScanPolicy = DEFAULT_POLICY,
): Analysis {
  const ctx = { config, linkScan: policy.linkScan };
  const signals: Signal[] = [];
  const coverage: Analysis['coverage'] = [];
  const disabled: Analysis['disabled'] = [];
  if (!policy.linkScan) disabled.push('link');
  if (!policy.attachmentScan) disabled.push('attachment');
  let domains: Analysis['domains'] = [];
  let displayMismatch: ReturnType<typeof inspectLinks>['displayMismatch'];
  let attachments: Analysis['attachments'] = [];
  if (mail.html && !mail.htmlInfo) {
    mail = { ...mail, htmlInfo: inspectHtml(mail.html) };
  }
  if (mail.source === 'dom') coverage.push('dom-only');
  if (mail.sourceCapped) coverage.push('source-cap');
  if (mail.htmlInfo?.limited || (policy.linkScan && mail.to.length > MAX_HTML_ITEMS)) coverage.push('analysis-limit');
  for (const check of checks) {
    try {
      if (!policy.linkScan && (check === checkLinks || check === checkUrlPrivacy)) continue;
      if (check === checkLinks) {
        const result = inspectLinks(mail, ctx);
        domains = result.domains;
        displayMismatch = result.displayMismatch;
        signals.push(...result.signals);
        if (result.limited && !coverage.includes('analysis-limit')) coverage.push('analysis-limit');
        continue;
      }
      if (check === checkMimeConsistency) {
        const result = inspectMimeConsistency(mail, policy.linkScan, displayMismatch);
        if (result.unavailable) coverage.push('mime-unavailable');
        signals.push(...result.signals);
        continue;
      }
      if (check === checkAttachments) {
        if (!policy.attachmentScan) continue;
        const result = inspectAttachments(mail.attachments, mail.sourceCapped);
        attachments = result.items;
        signals.push(...result.signals);
        for (const reason of result.coverage) if (!coverage.includes(reason)) coverage.push(reason);
        continue;
      }
      signals.push(...check(mail, ctx));
    } catch {
      // Preserve other checks, but a skipped rule must never result in an all-clear.
      if (!coverage.includes('check-error')) coverage.push('check-error');
    }
  }
  return { verdict: scoreSignals(signals, mail.auth !== null), coverage, disabled, attachments, domains };
}

export function scanMail(mail: MailWithHtml, policy: ScanPolicy): Analysis {
  return analyzeMailDetailed(mail, DEFAULT_CONFIG, ALL_CHECKS, policy);
}

export function analyzeMail(mail: ParsedMail, config = DEFAULT_CONFIG, checks = ALL_CHECKS): Verdict {
  return analyzeMailDetailed(mail, config, checks).verdict;
}

/** Parse a raw mail (.eml) and analyze it. */
export async function analyzeEml(raw: RawEmail, config: Config = DEFAULT_CONFIG): Promise<Verdict> {
  const mail = await parseEml(raw, config);
  return analyzeMail(mail, config);
}
