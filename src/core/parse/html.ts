import { Parser } from 'htmlparser2';
import type { Link, ParsedMail } from '../types';
import { hostOf } from '../util/domain';

const BLOCKS = new Set(['p', 'div', 'br', 'li', 'tr', 'td', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6']);
const OMIT = new Set(['head', 'script', 'style', 'template', 'title', 'noscript']);
const BARE_URL = /https?:\/\/[^\s<>"'）」』，。]+/gi;

interface HtmlInfo {
  text: string;
  /** Visible text outside anchors. A URL in a deceptive label isn't another destination. */
  unlinkedText: string;
  anchors: Link[];
  active: boolean;
  limited: boolean;
}

// Extra transient information from parseEml. Existing checks and DOM mail keep the ParsedMail contract.
export type MailWithHtml = ParsedMail & { htmlInfo?: HtmlInfo };

function webLink(href: string, text: string): Link {
  return { href, text, host: hostOf(href.startsWith('//') ? 'https:' + href : href) };
}

/** Extract inert text and link metadata in a single pass. Never construct a browser document. */
export function inspectHtml(html: string): HtmlInfo {
  const parts: string[] = [];
  const unlinked: string[] = [];
  const anchors: Link[] = [];
  let anchor: Link | undefined;
  let depth = 0;
  let hiddenAt = 0;
  let active = false;
  let limited = false;

  const parser = new Parser({
    onopentag(tag, attrs) {
      if (++depth > 128) {
        limited = true;
        parser.pause();
        return;
      }
      if (tag === 'script' || Object.entries(attrs).some(([name, value]) =>
        /^on[a-z]+$/.test(name) ||
        (['href', 'src', 'action', 'formaction', 'xlink:href'].includes(name) &&
          /^javascript:/i.test(value.replace(/[\t\n\r]/g, '').trimStart())),
      )) active = true;

      if (hiddenAt) return;
      if (OMIT.has(tag) || Object.hasOwn(attrs, 'hidden') ||
          /(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)\b/i.test(attrs.style ?? '')) {
        hiddenAt = depth;
        return;
      }
      if (BLOCKS.has(tag)) {
        parts.push('\n');
        unlinked.push('\n');
      }
      const href = attrs.href?.trim();
      if ((tag === 'a' || tag === 'area') && href) {
        unlinked.push(' ');
        if (href.length > 4096 || anchors.length >= 512) {
          limited = true;
          return;
        }
        const link = webLink(href, '');
        anchors.push(link);
        if (tag === 'a') anchor = link;
      }
    },
    ontext(text) {
      if (hiddenAt) return;
      parts.push(text);
      if (anchor) anchor.text += text;
      else unlinked.push(text);
    },
    onclosetag(tag) {
      if (!hiddenAt && BLOCKS.has(tag)) {
        parts.push('\n');
        unlinked.push('\n');
      }
      if (tag === 'a' && anchor) {
        anchor.text = anchor.text.trim();
        anchor = undefined;
      }
      if (hiddenAt === depth) hiddenAt = 0;
      depth--;
    },
  });
  // Bound decoded input even when the full-message view fetched a larger source.
  const budget = 256 * 1024;
  if (html.length > budget / 3) {
    const prefix = new Uint8Array(budget);
    const { read } = new TextEncoder().encodeInto(html, prefix);
    if (read < html.length) {
      limited = true;
      html = html.slice(0, read);
    }
  }
  parser.end(html);
  const text = parts.join('').replace(/[ \t]+/g, ' ').replace(/ ?\n[\n ]*/g, '\n').trim();
  return { text, unlinkedText: unlinked.join(''), anchors, active, limited };
}

/** Decode a text fragment without interpreting literal angle brackets as markup. */
export function decodeEntities(s: string): string {
  const parts: string[] = [];
  new Parser({ ontext: text => parts.push(text) }).end(s.replaceAll('<', '&lt;'));
  return parts.join('');
}

export function htmlToText(html: string): string {
  return inspectHtml(html).text;
}

export function mergeLinks(anchors: Link[], text: string): Link[] {
  const links: Link[] = [];
  const seen = new Set<string>();
  const seenHref = new Set<string>();
  for (const link of anchors) {
    const key = link.href + '\u0000' + link.text;
    if (seen.has(key)) continue;
    seen.add(key);
    seenHref.add(link.href);
    links.push(link);
  }
  for (const [url] of text.matchAll(BARE_URL)) {
    if (!seenHref.has(url)) {
      links.push(webLink(url, url));
      seenHref.add(url);
    }
  }
  return links;
}

export function extractLinks(html: string | null, text: string): Link[] {
  return mergeLinks(html ? inspectHtml(html).anchors : [], text);
}
