import type { Link } from '../types';

export const MAX_HTML_BYTES = 256 * 1024;
export const MAX_HTML_DEPTH = 128;
export const MAX_HTML_ITEMS = 512;
export const MAX_HTML_URL_LENGTH = 4096;
export const MAX_HTML_EVIDENCE_LENGTH = 160;

export const MAX_SRCSET_LENGTH = 16 * 1024;
export const MAX_CSS_LENGTH = 16 * 1024;

export function hasLinkAnalysisLimit(links: readonly Link[]): boolean {
  return links.length > MAX_HTML_ITEMS || links.some(link => link.href.length > MAX_HTML_URL_LENGTH || link.text.length > MAX_HTML_URL_LENGTH);
}
