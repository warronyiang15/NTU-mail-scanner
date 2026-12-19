import { parse } from 'tldts';
import { DEFAULT_CONFIG, type ScanPolicy } from '../core/config';
import { isBlockedLinkHost } from '../core/checks/links';
import { detectFileType } from '../core/util/file-type';
import { hasHtmlPrefix } from '../core/util/html-attachment';
import type { Attachment } from '../core/types';
import { getAttachmentExtension, getAttachmentMime } from '../core/util/attachment-catalog';
import { parseAttachmentFilename } from '../core/util/filename';
import { classifyTarget } from '../core/util/target';
import { inspectDomain } from '../core/util/confusables';
import type { Options, Mode } from './types';

export const MAX_FILE = 4 * 1024 * 1024;
export const MAX_LINKS = 20;
export const MAX_FILES = 20;
export const HASH = /^[a-f0-9]{64}$/;

export function validOptions(raw: unknown): raw is Options {
  const o = raw as Options;
  return !!o && typeof o.enabled === 'boolean' && typeof o.urls === 'boolean' &&
    typeof o.hashes === 'boolean' && typeof o.uploads === 'boolean' &&
    Array.isArray(o.extensions) && o.extensions.length <= 200 && new Set(o.extensions).size === o.extensions.length &&
    o.extensions.every(ext => typeof ext === 'string' && getAttachmentExtension(ext)?.extension === ext) &&
    (!o.uploads || o.extensions.length > 0);
}

const PRIVATE = /(?:auth|login|sign[-_]?in|logout|sso|oauth|reset|passw|recover|confirm|invita|invite|verif|activat|magic|token|secret|signed|signature|session|account|unsubscribe|recipient|redirect|callback|webmail|tracking|private|access|share|email|user|ticket|one[-_]?time|redeem|student|password|join|profile|personal|checkout|billing|payment|admin|intranet|localhost|internal|localdomain|nip\.io|sslip\.io|lvh\.me)/i;

export function publicUrl(raw: string): string | undefined {
  const target = classifyTarget(raw);
  if (!target.host || !target.destination || !['http', 'https'].includes(target.scheme)) return;
  const { host, destination } = target;
  if (isBlockedLinkHost(host, DEFAULT_CONFIG) || inspectDomain(host) === 'invalid') return;
  const parsed = parse(host, { allowPrivateDomains: true, extractHostname: false });
  if (!parsed.domain || !parsed.isIcann || parsed.isIp || parsed.isPrivate) return;
  const url = new URL(destination);
  if (url.port || url.username || url.password || url.hostname !== host || PRIVATE.test(destination)) return;
  // Only a small public subset is eligible. Never strip a sensitive component and query a different URL.
  if (/[%#@\\\s]|[^\x21-\x7e]/.test(raw) || /(?:^|\/)\.{1,2}(?:\/|$)/.test(raw)) return;
  if (host.split('.').some(label => label.length > 24 || /\d{3}|[a-f\d]{12}/i.test(label))) return;
  if (parsed.subdomain && !/^(?:www\d?|docs|blog|news|help|support|en|zh|events|download|static|cdn)$/i.test(parsed.subdomain)) return;
  const segments = url.pathname.split('/');
  if (segments.length > 8 || segments.some(segment => !/^[a-z.-]{0,24}$/.test(segment) || /[a-z]{17}/.test(segment))) return;
  if (segments.some(segment => /^(?:u|t|r|id|me|s|go|mail|click|link|track|v|code|key|otp|unsubscribe)$/.test(segment))) return;
  if (url.search && !/^\?(?:page=[1-9]\d{0,2}|lang=[a-z]{2}(?:-[a-z]{2})?)$/i.test(url.search)) return;
  return destination;
}

export function uploadName(name: string, options: Options) {
  const parsed = parseAttachmentFilename(name);
  const { flags, literalSuffix, suffix } = parsed;
  return options.uploads && !!literalSuffix && literalSuffix === suffix && options.extensions.includes(suffix)
    && !parsed.limited && !flags.ambiguous && !flags.pathComponents && !/[<>:"|?*]/.test(name)
    && name.trim() === name && !parsed.precedingSuffixes.some(s => !!getAttachmentExtension(s));
}

export function fileMode(file: Attachment, policy: ScanPolicy, complete: boolean): Mode | undefined {
  const options = policy.vt;
  if (!policy.attachmentScan || !options?.enabled || !options.ready || !complete || !file.content?.length ||
      file.size !== file.content.length || file.size > MAX_FILE) return;
  if (uploadName(file.filename, options) && file.mimeType.length <= 1024) {
    const extension = getAttachmentExtension(parseAttachmentFilename(file.filename).literalSuffix)!;
    const mime = getAttachmentMime(file.mimeType)?.type;
    const { family } = detectFileType(file.content);
    const mismatch = family ? !extension.compatible.includes(family) || (mime && !mime.compatible.includes(family))
      : hasHtmlPrefix(file.content) && extension.rule !== 'html';
    if (!mismatch) return 'upload';
  }
  return options.hashes ? 'hash' : undefined;
}

export async function sha256(bytes: Uint8Array) {
  const result = await crypto.subtle.digest('SHA-256', new Uint8Array(bytes));
  return Array.from(new Uint8Array(result), b => b.toString(16).padStart(2, '0')).join('');
}

export function encodeBytes(bytes: Uint8Array) {
  let data = '';
  for (let i = 0; i < bytes.length; i += 8192) data += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(data);
}
