import { getDomain, getPublicSuffix } from 'tldts';

/** URL → hostname (lowercase); empty string if it cannot be parsed */
export function hostOf(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

/**
 * Hostname → registrable domain (based on the Public Suffix List).
 * E.g. "cool.ntu.edu.tw" → "ntu.edu.tw", "ntu-edu.tw" → "ntu-edu.tw", "a.b.com.tw" → "b.com.tw".
 * This way "x.edu.tw" and "y.edu.tw" are treated as different organizations.
 */
export function registrableDomain(host: string): string {
  return getDomain(host.toLowerCase(), { allowPrivateDomains: true, extractHostname: false }) ?? host.toLowerCase();
}

/** Whether host equals parent or is a subdomain of it, e.g. isSubdomainOf("cc.ntu.edu.tw", "ntu.edu.tw") → true */
export function isSubdomainOf(host: string, parent: string): boolean {
  const h = host.toLowerCase();
  const p = parent.toLowerCase();
  return h === p || h.endsWith('.' + p);
}

/** Hostname → public suffix, e.g. "cc.ntu.edu.tw" → "edu.tw", "ntu-edu.tw" → "tw" */
export function publicSuffixOf(host: string): string {
  return getPublicSuffix(host.toLowerCase(), { allowPrivateDomains: true, extractHostname: false }) ?? '';
}
