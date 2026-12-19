import ntu from '../data/ntu.json';
import { isSubdomainOf, publicSuffixOf, registrableDomain } from './domain';

/**
 * NTU names and domains: is a domain NTU's, does it imitate NTU's, does a display name claim to be NTU.
 * Shared by checks/sender.ts and checks/links.ts. Background: docs/SPEC.md Q8.
 */

/** Suffixes only real institutions can register; a lookalike typo under these is not a realistic attack. */
const RESTRICTED_SUFFIXES = ['edu.tw', 'gov.tw', 'mil.tw'];

/** Whether host is NTU itself or one of its subdomains, e.g. "cool.ntu.edu.tw" */
export function isNtuDomain(host: string): boolean {
  return ntu.domains.some((d) => isSubdomainOf(host, d));
}

/** NTU itself, or a domain that legitimately sends NTU-related mail (data/ntu.json relatedDomains) */
export function isNtuRelatedDomain(host: string): boolean {
  return isNtuDomain(host) || ntu.relatedDomains.some((d) => isSubdomainOf(host, d));
}

/** Whether host belongs to a list of domains (each entry also covers its subdomains) */
export function inDomainList(host: string, list: readonly string[]): boolean {
  return list.some((d) => d.trim() !== '' && isSubdomainOf(host, d.trim()));
}

// ───────────────────────── Lookalike domains ─────────────────────────

export type LookalikeKind =
  /** The real domain is put in front of another one: ntu.edu.tw.evil.com */
  | 'embedded'
  /** Same letters once dots, hyphens and look-alike characters are ignored: ntu-edu.tw, ntu-edu.com */
  | 'mimic'
  /** One letter off: ntu-eud.tw */
  | 'typo'
  /** Contains "ntu" as a separate word: ntu-mail-verify.com (weaker, more false positives) */
  | 'keyword';

export interface Lookalike {
  kind: LookalikeKind;
  /** The NTU domain being imitated */
  target: string;
}

/**
 * Collapse characters that look alike and drop separators, so that "ntu-edu.tvv" and
 * "ntu.edu.tw" become comparable. Only covers ASCII tricks; IDN homographs (xn--) are not handled.
 */
function skeleton(s: string): string {
  return s
    .toLowerCase()
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/v/g, 'u')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/[.\-_]/g, '');
}

/** Edit distance where swapping two neighboring letters counts as one edit (optimal string alignment) */
export function editDistance(a: string, b: string): number {
  const d: number[][] = Array.from({ length: a.length + 1 }, (_, i) =>
    Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)),
  );
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(d[i - 1]![j]! + 1, d[i]![j - 1]! + 1, d[i - 1]![j - 1]! + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, d[i - 2]![j - 2]! + 1);
      d[i]![j] = v;
    }
  }
  return d[a.length]![b.length]!;
}

/**
 * Whether host imitates an NTU domain; null if it does not (or if it is NTU, NTU-related,
 * or a known real organization such as ntu.edu.sg).
 */
export function ntuLookalike(host: string): Lookalike | null {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (!h || !h.includes('.') || /^[\d.]+$/.test(h) || h.includes(':')) return null; // empty, bare name or IP
  if (isNtuRelatedDomain(h) || inDomainList(h, ntu.otherOrgDomains)) return null;

  const reg = registrableDomain(h);
  const suffix = publicSuffixOf(h);
  const restricted = RESTRICTED_SUFFIXES.includes(suffix);
  // The part the attacker chose, e.g. "ntu-edu" for ntu-edu.tw, "ntuedu" for ntuedu.com.tw
  const label = suffix && reg.endsWith('.' + suffix) ? reg.slice(0, -suffix.length - 1) : reg;

  for (const target of ntu.domains) {
    if (h.startsWith(target + '.') || h.includes('.' + target + '.')) return { kind: 'embedded', target };

    // What a domain must spell out to look like NTU's: "ntu.edu.tw" without its last label
    const core = skeleton(target.split('.').slice(0, -1).join('.')); // "ntuedu"
    const full = skeleton(target); // "ntuedutw"
    if (skeleton(h).includes(core)) return { kind: 'mimic', target };

    if (!restricted) {
      const l = skeleton(label);
      if (editDistance(l, core) <= 1 || editDistance(l, full) <= 1) return { kind: 'typo', target };
    }
  }

  if (!restricted) {
    const tokens = h.split(/[.\-_]/);
    if (tokens.some((t) => ntu.brandTokens.includes(t))) return { kind: 'keyword', target: ntu.domains[0]! };
  }
  return null;
}

// ───────────────────────── Display names ─────────────────────────

/** Normalize a display name for matching: full-width → half-width, no zero-width characters, 台 → 臺, lowercase */
export function normalizeName(name: string): string {
  return name
    .normalize('NFKC')
    .replace(/[\u200b-\u200f\u2060\ufeff\u00ad]/g, '')
    .replace(/台/g, '臺')
    .toLowerCase();
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Latin brand names match as whole words; Chinese ones anywhere once spaces are removed */
const BRAND_MATCHERS = ntu.brandNames.map((brand) => {
  const n = normalizeName(brand);
  if (/^[\x20-\x7e]+$/.test(n)) {
    const words = n.split(/\s+/).map(escapeRe).join('\\s+');
    const re = new RegExp(`(?<![a-z0-9])${words}(?![a-z0-9])`);
    return { brand, test: (name: string) => re.test(name) };
  }
  const compact = n.replace(/\s+/g, '');
  return { brand, test: (name: string) => name.replace(/\s+/g, '').includes(compact) };
});

/** The NTU name a display name claims, e.g. "臺大計算機中心 NTU CC" → "臺大"; null if none */
export function findNtuBrand(displayName: string): string | null {
  const n = normalizeName(displayName);
  return BRAND_MATCHERS.find((m) => m.test(n))?.brand ?? null;
}
