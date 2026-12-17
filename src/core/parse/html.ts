import type { Link } from '../types';
import { hostOf } from '../util/domain';

const NAMED_ENTITIES: Record<string, string> = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ',
};

export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (whole, body: string) => {
    if (body[0] === '#') {
      const code = body[1]?.toLowerCase() === 'x' ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : whole;
    }
    return NAMED_ENTITIES[body.toLowerCase()] ?? whole;
  });
}

/** Roughly convert HTML to plain text (no DOM needed, so it also works in Node tests). */
export function htmlToText(html: string): string {
  const text = html
    .replace(/<(script|style|head)[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|li|tr|h[1-6])>/gi, '\n')
    .replace(/<[^>]+>/g, ' ');
  return decodeEntities(text)
    .replace(/[ \t]+/g, ' ')
    .replace(/\s*\n\s*/g, '\n')
    .trim();
}

const A_TAG = /<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi;
const BARE_URL = /https?:\/\/[^\s<>"'）」』，。]+/gi;

/**
 * Find every link in the HTML and plain-text bodies.
 * TODO(wzwr): this is a simple regex version; it can be improved later (e.g. <area>, form actions).
 */
export function extractLinks(html: string | null, text: string): Link[] {
  const links: Link[] = [];
  const seen = new Set<string>();
  const seenHref = new Set<string>();
  const add = (href: string, label: string) => {
    const key = href + '\u0000' + label;
    if (!href || seen.has(key)) return;
    seen.add(key);
    seenHref.add(href);
    links.push({ href, text: label, host: hostOf(href) });
  };

  if (html) {
    for (const m of html.matchAll(A_TAG)) {
      const href = decodeEntities((m[1] ?? m[2] ?? m[3] ?? '').trim());
      add(href, htmlToText(m[4] ?? ''));
    }
  }
  // Bare URLs in plain text: skip any that already appeared as an <a> href
  for (const m of text.matchAll(BARE_URL)) {
    if (!seenHref.has(m[0])) add(m[0], m[0]);
  }
  return links;
}
