import { Parser } from 'htmlparser2';
import type { Link, ParsedMail } from '../types';
import type { MimeAlternatives } from './mime-alternatives';
import { classifyTarget, isScriptSchemeTarget } from '../util/target';
import { MAX_CSS_LENGTH, MAX_HTML_BYTES, MAX_HTML_DEPTH, MAX_HTML_ITEMS, MAX_HTML_URL_LENGTH } from './html-limits';
import { createHtmlPrivacyReader, type HtmlPrivacy } from './html-privacy';

const BLOCKS = new Set(['p', 'div', 'br', 'li', 'tr', 'td', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6']);
const OMIT = new Set(['head', 'script', 'style', 'template', 'title', 'noscript']);
const EMBEDDED_ANIMATION_HANDLER = /(?:^|[\s"'`])onanimationstart\s*=/i;
export const BARE_URL = /https?:\/\/[^\s<>"'）」』，。]+/gi;

interface HtmlInfo {
  text: string;
  /** Visible text outside anchors. A URL in a deceptive label isn't another destination. */
  unlinkedText: string;
  anchors: Link[];
  footerAnchors?: Set<Link>;
  active: boolean;
  unsafeEventHandler: boolean;
  limited: boolean;
  privacy: HtmlPrivacy;
}

// Extra transient information from parseEml. Existing checks and DOM mail keep the ParsedMail contract.
export type MailWithHtml = ParsedMail & { htmlInfo?: HtmlInfo; sourceCapped?: boolean; alternatives?: MimeAlternatives };

function webLink(href: string, text: string): Link {
  return { href, text, host: classifyTarget(href).host };
}

/** Extract inert text and link metadata in a single pass. Never construct a browser document. */
export function inspectHtml(html: string): HtmlInfo {
  const parts: string[] = [];
  const unlinked: string[] = [];
  const anchors: Link[] = [];
  let anchor: Link | undefined;
  let footerAt = 0;
  let footerAnchors: Set<Link> | undefined;
  let depth = 0;
  let hiddenAt = 0;
  let concealedAt = 0;
  const visibility: Array<{ depth: number; hidden: boolean }> = [];
  let inertAt = 0;
  let styleAt = 0;
  let stylesheet = '';
  let active = false;
  let animationHandler = false;
  let limited = false;
  const resources = createHtmlPrivacyReader();

  const parser = new Parser({
    onopentag(tag, attrs) {
      if (++depth > MAX_HTML_DEPTH) {
        limited = true;
        parser.pause();
        return;
      }
      if (tag === 'script' || Object.entries(attrs).some(([name, value]) =>
        /^on[a-z]+$/.test(name) ||
        /(?:^|[\s"'`])on[a-z]{3,}\s*=/i.test(value) ||
        (['href', 'src', 'action', 'formaction', 'xlink:href'].includes(name) &&
          isScriptSchemeTarget(value)),
      )) active = true;
      if (attrs.onanimationstart?.trim() || (tag === 'body' && EMBEDDED_ANIMATION_HANDLER.test(attrs.name ?? ''))) {
        animationHandler = true;
      }

      let hidden = false;
      if (!inertAt) {
        if (tag === 'template' || tag === 'noscript') {
          inertAt = depth;
        } else {
          const inheritedVisibility = visibility.at(-1)?.hidden ?? false;
          const flags = resources.element(tag, attrs, concealedAt !== 0, inheritedVisibility);
          hidden = flags.hidden;
          if (flags.visibilityHidden !== inheritedVisibility) visibility.push({ depth, hidden: flags.visibilityHidden });
          if (!concealedAt && flags.hidesSubtree) concealedAt = depth;
          if (tag === 'style' && (!attrs.type || attrs.type.trim().toLowerCase() === 'text/css')) {
            styleAt = depth;
            stylesheet = '';
          }
        }
      }

      if (hiddenAt) return;
      if (OMIT.has(tag) || hidden) {
        hiddenAt = depth;
        return;
      }
      if (BLOCKS.has(tag)) {
        parts.push('\n');
        unlinked.push('\n');
      }
      if (!footerAt && (tag === 'footer' || attrs.role === 'contentinfo')) footerAt = depth;
      const href = attrs.href;
      if ((tag === 'a' || tag === 'area') && href !== undefined) {
        unlinked.push(' ');
        if (href.length > MAX_HTML_URL_LENGTH || anchors.length >= MAX_HTML_ITEMS) {
          limited = true;
          return;
        }
        const link: Link & { downloadName?: string } = webLink(href, tag === 'area' ? attrs.alt ?? '' : '');
        if (attrs.download) {
          if (attrs.download.length > MAX_HTML_URL_LENGTH) limited = true;
          else link.downloadName = attrs.download;
        }
        anchors.push(link);
        if (footerAt) (footerAnchors ??= new Set()).add(link);
        if (tag === 'a') anchor = link;
      }
    },
    ontext(text) {
      if (styleAt) {
        const remaining = MAX_CSS_LENGTH - stylesheet.length;
        stylesheet += text.slice(0, remaining);
        if (text.length > remaining) limited = true;
      }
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
      if (styleAt === depth) {
        resources.stylesheet(stylesheet);
        stylesheet = '';
        styleAt = 0;
      }
      if (concealedAt === depth) concealedAt = 0;
      if (visibility.at(-1)?.depth === depth) visibility.pop();
      if (inertAt === depth) inertAt = 0;
      if (footerAt === depth) footerAt = 0;
      if (hiddenAt === depth) hiddenAt = 0;
      depth--;
    },
  });
  // Bound decoded input even when the full-message view fetched a larger source.
  if (html.length > MAX_HTML_BYTES / 3) {
    const prefix = new Uint8Array(MAX_HTML_BYTES);
    const { read } = new TextEncoder().encodeInto(html, prefix);
    if (read < html.length) {
      limited = true;
      html = html.slice(0, read);
    }
  }
  const malformedEventHandler = /<body\b[^<>]{0,4096}\bname\s*=\s*"[^"<>]*\bon[a-z]{3,}\s*=[^"<>]*>/i.test(html);
  parser.end(html);
  const unsafeEventHandler = animationHandler || malformedEventHandler;
  const text = parts.join('').replace(/[ \t]+/g, ' ').replace(/ ?\n[\n ]*/g, '\n').trim();
  const privacy = resources.finish();
  return {
    text, unlinkedText: unlinked.join(''), anchors, footerAnchors, active: active || unsafeEventHandler,
    unsafeEventHandler, ...privacy, limited: limited || privacy.limited,
  };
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
    const key = link.href + '\u0000' + link.text + '\u0000' + ('downloadName' in link ? link.downloadName : '');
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
