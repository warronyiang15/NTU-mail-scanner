import { MAX_HTML_URL_LENGTH } from '../parse/html-limits';

interface TargetDetails {
  original: string;
  scheme: string;
  host: string;
}

export type TargetDecision = TargetDetails & (
  | { action: 'pass'; reason: 'https'; destination: string }
  | { action: 'pass'; reason: 'fragment' | 'mailto' | 'tel'; destination?: never }
  | { action: 'confirm'; reason: 'insecure-http' | 'external-app'; destination: string }
  | { action: 'block'; reason: 'script-scheme' | 'unsafe-scheme'; destination?: never }
  | { action: 'invalid'; reason: 'relative' | 'unknown-scheme' | 'malformed' | 'control-characters' | 'too-long'; destination?: never }
);

const SCHEME = /^([a-z][a-z0-9+.-]*):/i;
const SCRIPT_SCHEMES = new Set(['javascript', 'vbscript']);
const BLOCKED_SCHEMES = new Set([
  'data', 'file', 'blob', 'filesystem', 'about', 'view-source', 'devtools',
  'chrome', 'chrome-extension', 'chrome-untrusted', 'chrome-search', 'chrome-error',
  'edge', 'edge-extension', 'moz-extension', 'resource', 'safari-extension', 'safari-web-extension',
]);
const APP_SCHEMES = new Set(['zoommtg', 'msteams']);
const AMBIGUOUS_RAW = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\p{Cf}\p{Cs}]/u;
const AMBIGUOUS_TRIMMED = /\p{Cc}/u;

export function normalizeTargetHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.+$/, '');
}

export function isScriptSchemeTarget(raw: string): boolean {
  const browserTarget = raw.replace(/^[\u0000-\u0020]+/, '').replace(/[\t\n\r]/g, '');
  return SCRIPT_SCHEMES.has(SCHEME.exec(browserTarget)?.[1]?.toLowerCase() ?? '');
}

export function classifyTarget(raw: string): TargetDecision {
  const original = raw;
  if (raw.length > MAX_HTML_URL_LENGTH) {
    return { original, scheme: '', host: '', action: 'invalid', reason: 'too-long' };
  }
  const target = raw.trim();
  const schemeRelative = target.startsWith('//');
  const scheme = schemeRelative ? 'https' : SCHEME.exec(target)?.[1]?.toLowerCase() ?? '';
  const details = { original, scheme, host: '' };
  const invalid = (reason: Extract<TargetDecision, { action: 'invalid' }>['reason']): TargetDecision => ({
    ...details, action: 'invalid', reason,
  });

  if (AMBIGUOUS_RAW.test(raw) || AMBIGUOUS_TRIMMED.test(target)) return invalid('control-characters');
  if (!target) return invalid('malformed');
  if (target.startsWith('#')) return { ...details, action: 'pass', reason: 'fragment' };
  if (!scheme) return invalid('relative');
  if (SCRIPT_SCHEMES.has(scheme)) return { ...details, action: 'block', reason: 'script-scheme' };
  if (BLOCKED_SCHEMES.has(scheme)) return { ...details, action: 'block', reason: 'unsafe-scheme' };

  const web = scheme === 'https' || scheme === 'http';
  const native = scheme === 'mailto' || scheme === 'tel';
  const app = APP_SCHEMES.has(scheme);
  if (!web && !native && !app) return invalid('unknown-scheme');
  const absolute = schemeRelative ? 'https:' + target : target;
  if (web && (!/^https?:\/\/[^/?#]/i.test(absolute) || absolute.includes('\\'))) return invalid('malformed');

  let url: URL;
  try {
    url = new URL(absolute);
  } catch {
    return invalid('malformed');
  }
  if (web) {
    const host = normalizeTargetHost(url.hostname);
    if (!host) return invalid('malformed');
    return scheme === 'https'
      ? { ...details, host, action: 'pass', reason: 'https', destination: url.href }
      : { ...details, host, action: 'confirm', reason: 'insecure-http', destination: url.href };
  }
  if (native) {
    if (target.slice(scheme.length + 1).startsWith('/') || (!url.pathname && (scheme === 'tel' || !url.search))) {
      return invalid('malformed');
    }
    return { ...details, action: 'pass', reason: scheme };
  }
  if (!url.hostname && !url.pathname.replace(/^\/+$/, '')) return invalid('malformed');
  return { ...details, action: 'confirm', reason: 'external-app', destination: url.href };
}
