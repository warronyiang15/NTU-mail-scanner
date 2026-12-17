import type { RawEmail } from 'postal-mime';
import { ALL_CHECKS } from './checks';
import { DEFAULT_CONFIG } from './config';
import { parseEml } from './parse/mime';
import { scoreSignals } from './score';
import type { Check, Config, ParsedMail, Signal, Verdict } from './types';

/** Run every check on a parsed mail and return the verdict. */
export function analyzeMail(
  mail: ParsedMail,
  config: Config = DEFAULT_CONFIG,
  checks: Check[] = ALL_CHECKS,
): Verdict {
  const ctx = { config };
  const signals: Signal[] = [];
  for (const check of checks) {
    try {
      signals.push(...check(mail, ctx));
    } catch (err) {
      // One broken check must not break the whole scan.
      console.error(`[ntu-mail-scanner] check "${check.name}" failed:`, err);
    }
  }
  return scoreSignals(signals, mail.auth !== null);
}

/** Parse a raw mail (.eml) and analyze it. */
export async function analyzeEml(raw: RawEmail, config: Config = DEFAULT_CONFIG): Promise<Verdict> {
  const mail = await parseEml(raw, config);
  return analyzeMail(mail, config);
}
