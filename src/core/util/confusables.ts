import bidiFactory from 'bidi-js';
import { parse } from 'tldts';
import { toASCII, toUnicode } from 'tr46';
import unicode from '../data/unicode-security.json';
import ntu from '../data/ntu.json';
import { MAX_HTML_URL_LENGTH } from '../parse/html-limits';
import { classifyTarget } from './target';

const mappings: Record<number, string> = unicode.mappings;
const ranges = unicode.ranges as [number, number, string][];
const bidi = bidiFactory();
const idna = { checkBidi: true, checkJoiners: true, useSTD3ASCIIRules: true };
const asciiLabel = /^[a-z0-9-]+$/i;
const domainLabel = /^[\p{L}\p{M}\p{N}-]+(?:[.。．｡][\p{L}\p{M}\p{N}-]+)+[.。．｡]?$/u;

export function displayedHost(label: string): string {
  if (label.length > MAX_HTML_URL_LENGTH) return '';
  const text = label.trim();
  if (/^(?:https?:)?\/\//i.test(text)) return classifyTarget(text).host;
  return domainLabel.test(text) ? classifyTarget('https://' + text).host : '';
}

// UTS #39 §§4–5. Apply LTR visual order to each DNS label, preserving combining sequences.
export function skeleton(label: string): string {
  let text = label;
  if (!asciiLabel.test(text) && Array.from(text).some(c => ['R', 'AL'].includes(bidi.getBidiCharTypeName(c)))) {
    const clusters = text.match(/\P{M}\p{M}*|\p{M}+/gu) ?? [];
    // bidi-js indexes UTF-16 units. Use one same-direction stand-in per supplementary base.
    const bases = clusters.map(c => {
      if (c.codePointAt(0)! <= 0xffff) return c[0];
      const type = bidi.getBidiCharTypeName(c);
      return type === 'R' ? 'א' : type === 'AL' ? 'ا' : type === 'AN' ? '١' : type === 'EN' ? '1' : 'a';
    }).join('');
    const levels = bidi.getEmbeddingLevels(bases, 'ltr');
    text = bidi.getReorderedIndices(bases, levels).map(i => {
      const cluster = clusters[i]!;
      const mirror = levels.levels[i]! % 2 && bidi.getMirroredCharacter(cluster[0]!);
      return mirror ? mirror + cluster.slice(1) : cluster;
    }).join('');
  }
  const normalized = text.normalize('NFD').replace(/\p{Default_Ignorable_Code_Point}/gu, '');
  return Array.from(normalized, c => mappings[c.codePointAt(0)!] ?? c).join('').normalize('NFD');
}

const combinations: Record<string, string[]> = {
  Hani: ['Hanb', 'Jpan', 'Kore'], Hira: ['Jpan'], Kana: ['Jpan'], Hang: ['Kore'], Bopo: ['Hanb'],
};

function scripts(code: number): string[] {
  let low = 0, high = ranges.length - 1;
  while (low <= high) {
    const mid = (low + high) >>> 1;
    const [first, last, names] = ranges[mid]!;
    if (code < first) high = mid - 1;
    else if (code > last) low = mid + 1;
    else return names.split(' ').flatMap(name => [name, ...(combinations[name] ?? [])]);
  }
  return [];
}

export function labelRisk(label: string, key = skeleton(label)): 'mixed' | 'whole' | null {
  if (asciiLabel.test(label) || !asciiLabel.test(key)) return null;
  let resolved: string[] | undefined;
  let nonLatin: string[] | undefined;
  for (const c of label) {
    const set = scripts(c.codePointAt(0)!);
    if (!set.length) continue;
    resolved = resolved ? resolved.filter(s => set.includes(s)) : set;
    if (!set.includes('Latn')) nonLatin = nonLatin ? nonLatin.filter(s => set.includes(s)) : set;
  }
  if (!resolved || resolved.includes('Latn')) return null;
  if (resolved.length) return 'whole';
  if (nonLatin?.some(s => ['Jpan', 'Kore', 'Hanb'].includes(s))) return null;
  return 'mixed';
}

// Local reference set v1. References support specific comparisons, never gate label checks.
const references = [
  ...ntu.domains, 'amazon.com', 'amazon.co.jp', 'amazon.co.uk', 'amazon.de', 'amazon.ca',
  'google.com', 'gmail.com', 'microsoft.com', 'office.com', 'outlook.com', 'live.com',
  'apple.com', 'icloud.com', 'paypal.com', 'facebook.com', 'instagram.com', 'linkedin.com',
  'github.com', 'dropbox.com', 'adobe.com', 'yahoo.com', 'netflix.com', 'line.me', 'zoom.us',
];
const referenceIndex = new Map(references.map(host => [host.split('.').map(skeleton).join('.'), host]));
const referenceWidths = [...new Set(references.map(host => host.split('.').length))];

function describe(host: string) {
  const parsed = parse(host, { allowPrivateDomains: true, extractHostname: false });
  if (parsed.isIp) return null;
  if (host.length > 253 || !host) return undefined;
  const ascii = host.split('.');
  if (ascii.some(s => !s || s.length > 63 || !asciiLabel.test(s) || s.startsWith('-') || s.endsWith('-'))) return undefined;
  let labels = ascii;
  if (ascii.some(s => s.startsWith('xn--'))) {
    const decoded = toUnicode(host, idna);
    if (decoded.error || toASCII(decoded.domain, { ...idna, verifyDNSLength: true }) !== host) return undefined;
    labels = decoded.domain.split('.');
  }
  const domain = parsed.domain ?? host;
  const keys = labels.map(skeleton);
  const domainKey = keys.slice(-domain.split('.').length).join('.');
  return { domain, domainKey, keys, suspicious: labels.some((s, i) => labelRisk(s, keys[i])) };
}

export interface DomainWarning {
  host: string;
  reference?: string;
}

export function inspectDomain(host: string, shownHost = ''): DomainWarning | 'invalid' | null {
  const actual = describe(host);
  if (actual === undefined) return 'invalid';
  if (!actual) return null;
  const shown = shownHost && shownHost !== host ? describe(shownHost) : null;
  if (shown) {
    if (shown.keys.join('.') === actual.keys.join('.')) return { host, reference: shownHost };
    if (shown.domain !== actual.domain && shown.domainKey === actual.domainKey) return { host, reference: shown.domain };
  }
  // A lookalike inside the public suffix can itself change the registrable boundary.
  for (const width of referenceWidths) {
    if (width > actual.keys.length || width < actual.domain.split('.').length) continue;
    const reference = referenceIndex.get(actual.keys.slice(-width).join('.'));
    if (reference && host !== reference && !host.endsWith('.' + reference)) return { host, reference };
  }
  return actual.suspicious ? { host } : null;
}
