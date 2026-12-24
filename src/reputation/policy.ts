import { DEFAULT_CONFIG, type ScanPolicy } from '../core/config';
import { isBlockedLinkHost } from '../core/checks/links';
import { detectFileType } from '../core/util/file-type';
import { hasHtmlPrefix } from '../core/util/html-attachment';
import type { Attachment } from '../core/types';
import { getAttachmentExtension, getAttachmentMime } from '../core/util/attachment-catalog';
import { parseAttachmentFilename } from '../core/util/filename';
import { classifyTarget } from '../core/util/target';
import { inspectDomain } from '../core/util/confusables';
import { DEFAULT_HOURLY_LIMIT, MAX_HOURLY_LIMIT, type Options, type Mode } from './types';

export const MAX_FILE = 4 * 1024 * 1024;
export const MAX_LINKS = 20;
export const MAX_FILES = 20;
export const HASH = /^[a-f0-9]{64}$/;

export function canUpload(extension: string) {
  const group = getAttachmentExtension(extension)?.group;
  return !!group && group !== 'system' && group !== 'disk-image';
}

export function sanitizeOptions({ enabled, urls, hashes, uploads, extensions, hashExtensions, urlMode, hourlyLimit }: Options): Options {
  const selected = extensions.filter(canUpload);
  return { enabled, urls, hashes, uploads: uploads && selected.length > 0, extensions: selected,
    hourlyLimit: hourlyLimit ?? DEFAULT_HOURLY_LIMIT,
    ...(hashExtensions !== undefined ? { hashExtensions: hashExtensions.filter(canUpload) } : {}),
    ...(urls ? { urlMode: urlMode ?? 'ask' } : {}) };
}

export function validHourlyLimit(limit: unknown): limit is number {
  return typeof limit === 'number' && Number.isInteger(limit) && limit >= 1 && limit <= MAX_HOURLY_LIMIT;
}

function validExtensions(list: unknown): list is string[] {
  return Array.isArray(list) && list.length <= 200 && new Set(list).size === list.length &&
    list.every(ext => typeof ext === 'string' && getAttachmentExtension(ext)?.extension === ext);
}

export function validOptions(raw: unknown): raw is Options {
  const o = raw as Options;
  return !!o && typeof o.enabled === 'boolean' && typeof o.urls === 'boolean' &&
    typeof o.hashes === 'boolean' && typeof o.uploads === 'boolean' &&
    (o.urlMode === undefined || o.urlMode === 'ask' || o.urlMode === 'always') &&
    (o.hourlyLimit === undefined || validHourlyLimit(o.hourlyLimit)) &&
    validExtensions(o.extensions) && (o.hashExtensions === undefined || validExtensions(o.hashExtensions)) &&
    (!o.uploads || o.extensions.length > 0);
}

export function urlDecision(raw: string): { value?: string; reason?: string } {
  const { host, destination, scheme } = classifyTarget(raw);
  if (!host || !destination || !['http', 'https'].includes(scheme) || inspectDomain(host) === 'invalid')
    return { reason: '無法確認網址格式' };
  if (isBlockedLinkHost(host, DEFAULT_CONFIG)) return { reason: '網域已封鎖' };
  const url = new URL(destination);
  if (url.username || url.password) return { reason: '網址內嵌帳號或密碼' };
  url.hash = '';
  return { value: url.href };
}

export function uploadName(name: string, options: Options) {
  const parsed = parseAttachmentFilename(name);
  const { flags, literalSuffix, suffix } = parsed;
  return options.uploads && !!literalSuffix && literalSuffix === suffix && canUpload(suffix) && options.extensions.includes(suffix)
    && !parsed.limited && !flags.ambiguous && !flags.pathComponents && !/[<>:"|?*]/.test(name)
    && name.trim() === name && !parsed.precedingSuffixes.some(s => !!getAttachmentExtension(s));
}

export function hashName(name: string, options: Options) {
  if (!options.hashes) return false;
  if (options.hashExtensions === undefined) return true;
  const { literalSuffix, suffix, flags, limited } = parseAttachmentFilename(name);
  return !limited && !flags.ambiguous && !flags.pathComponents && literalSuffix === suffix &&
    canUpload(literalSuffix) && options.hashExtensions.includes(literalSuffix);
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
  return hashName(file.filename, options) ? 'hash' : undefined;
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
