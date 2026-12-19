import type { RawEmail } from 'postal-mime';
import { ALL_CHECKS } from './checks';
import { hasLinkAnalysisLimit } from './checks/links';
import { DEFAULT_CONFIG } from './config';
import { inspectHtml, type MailWithHtml } from './parse/html';
import { parseEml } from './parse/mime';
import { scoreSignals } from './score';
import type { Check, Config, ParsedMail, Signal, Verdict } from './types';

export interface Analysis {
  verdict: Verdict;
  /** Reasons the analysis was incomplete. Never include mail contents or exceptions. */
  coverage: Array<'dom-only' | 'analysis-limit' | 'check-error'>;
}

export function analyzeMailDetailed(
  mail: MailWithHtml,
  config: Config = DEFAULT_CONFIG,
  checks: Check[] = ALL_CHECKS,
): Analysis {
  const ctx = { config };
  const signals: Signal[] = [];
  const coverage: Analysis['coverage'] = [];
  if (mail.html && !mail.htmlInfo) {
    mail = { ...mail, htmlInfo: inspectHtml(mail.html) };
  }
  if (mail.source === 'dom') coverage.push('dom-only');
  if (mail.htmlInfo?.limited || hasLinkAnalysisLimit(mail.links)) coverage.push('analysis-limit');
  for (const check of checks) {
    try {
      signals.push(...check(mail, ctx));
    } catch {
      // Preserve other checks, but a skipped rule must never result in an all-clear.
      if (!coverage.includes('check-error')) coverage.push('check-error');
    }
  }
  return { verdict: scoreSignals(signals, mail.auth !== null), coverage };
}

export function analyzeMail(mail: ParsedMail, config = DEFAULT_CONFIG, checks = ALL_CHECKS): Verdict {
  return analyzeMailDetailed(mail, config, checks).verdict;
}

/** Parse a raw mail (.eml) and analyze it. */
export async function analyzeEml(raw: RawEmail, config: Config = DEFAULT_CONFIG): Promise<Verdict> {
  const mail = await parseEml(raw, config);
  return analyzeMail(mail, config);
}
