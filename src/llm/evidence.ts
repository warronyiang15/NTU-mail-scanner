import { parse } from 'tldts';
import type { Analysis } from '../core/engine';
import type { ParsedMail } from '../core/types';
import type { ScanPolicy } from '../core/config';
import { classifyTarget } from '../core/util/target';
import type { LlmOptions } from './types';

const MAX_BODY = 6000;
const MAX_SUBJECT = 240;
const MAX_ATTACHMENT_TEXT = 2000;
const MAX_ATTACHMENTS = 6;
const MAX_DOMAINS = 4;

type AttachmentEvidence = { suffix?: string; size?: number; flags: string[]; text?: string };
type EvidencePolicy = Pick<ScanPolicy, 'linkScan' | 'attachmentScan'>;
export interface LlmEvidence {
  subject?: string;
  body?: string;
  sender?: { domain?: string; flags: string[] };
  attachments?: AttachmentEvidence[];
  domains?: string[];
}

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function scrub(value: unknown, limit: number): string | undefined {
  if (typeof value !== 'string') return;
  const text = value.slice(0, limit + 2048).normalize('NFKC')
    .replace(/\p{Cf}/gu, '')
    .replace(/(?:\b[a-z][a-z0-9+.\-]*:\/\/|(?:^|\s)\/\/|\bwww\.)[^\s<>"']+/gi, '[URL]')
    .replace(/[\w.!#$%&'*+/=?^_`{|}~-]+@[\w.-]+\.[\p{L}]{2,}/gu, '[EMAIL]')
    .replace(/\b[a-z]\d{8}\b/gi, '[STUDENT_ID]')
    .slice(0, limit).trim();
  return text || undefined;
}

function publicDomain(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.length > 253 || !/^[a-z0-9.-]+$/i.test(value)) return;
  const { domain, isIcann, isIp } = parse(value.toLowerCase(), { extractHostname: false, validateHostname: true });
  if (domain && isIcann && !isIp) return domain;
}

function flags(value: unknown, rule: RegExp): string[] {
  return Array.isArray(value) ? value.slice(0, 12).filter((flag): flag is string =>
    typeof flag === 'string' && rule.test(flag)) : [];
}

export function filterEvidence(raw: unknown, options: LlmOptions, policy: EvidencePolicy): LlmEvidence {
  const input = record(raw);
  const evidence: LlmEvidence = {};
  if (options.body) {
    const subject = scrub(input.subject, MAX_SUBJECT);
    const body = scrub(input.body, MAX_BODY);
    if (subject) evidence.subject = subject;
    if (body) evidence.body = body;
  }
  if (options.sender) {
    const sender = record(input.sender);
    const domain = publicDomain(sender.domain);
    const indicators = flags(sender.flags, /^(auth|sender)\.[a-z-]{1,40}$/);
    if (domain || indicators.length) evidence.sender = { ...(domain ? { domain } : {}), flags: indicators };
  }
  if (options.attachments && policy.attachmentScan && Array.isArray(input.attachments)) {
    const attachments: AttachmentEvidence[] = [];
    for (const entry of input.attachments.slice(0, MAX_ATTACHMENTS)) {
      const item = record(entry);
      const suffix = typeof item.suffix === 'string' && /^\.[a-z0-9]{1,12}$/.test(item.suffix) ? item.suffix : undefined;
      const size = typeof item.size === 'number' && Number.isSafeInteger(item.size) && item.size >= 0 ? item.size : undefined;
      const text = options.attachmentText ? scrub(item.text, MAX_ATTACHMENT_TEXT) : undefined;
      const indicators = flags(item.flags, /^attachment\.[a-z-]{1,40}$/);
      if (suffix || size !== undefined || text || indicators.length) attachments.push({
        ...(suffix ? { suffix } : {}), ...(size !== undefined ? { size } : {}), flags: indicators, ...(text ? { text } : {}),
      });
    }
    if (attachments.length) evidence.attachments = attachments;
  }
  if (options.websites && policy.linkScan && Array.isArray(input.domains)) {
    const domains = [...new Set(input.domains.slice(0, 32).map(publicDomain).filter((value): value is string => !!value))]
      .slice(0, MAX_DOMAINS);
    if (domains.length) evidence.domains = domains;
  }
  return evidence;
}

function attachmentExcerpt(file: ParsedMail['attachments'][number], suffix: string | undefined): string | undefined {
  const mime = file.mimeType.split(';', 1)[0]?.toLowerCase();
  if (!file.content || file.size !== file.content.byteLength ||
      !((suffix === '.txt' && mime === 'text/plain') || (suffix === '.csv' && mime === 'text/csv'))) return;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(file.content.subarray(0, 8000), { stream: file.size > 8000 });
    if (!/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(text)) return text;
  } catch {
    return;
  }
}

export function collectEvidence(mail: ParsedMail, analysis: Analysis, llm: LlmOptions, policy: EvidencePolicy): LlmEvidence {
  return filterEvidence({
    ...(llm.body ? { subject: mail.subject, body: mail.text } : {}),
    ...(llm.sender ? { sender: {
      domain: mail.from?.domain,
      flags: analysis.verdict.signals.map(item => item.id),
    } } : {}),
    ...(llm.attachments && policy.attachmentScan ? { attachments: mail.attachments.slice(0, MAX_ATTACHMENTS).map((file, index) => {
      const item = analysis.attachments[index];
      const suffix = item?.suffix;
      return { suffix, size: file.size, flags: item?.signals.map(signal => signal.id),
        ...(llm.attachmentText ? { text: attachmentExcerpt(file, suffix) } : {}) };
    }) } : {}),
    ...(llm.websites && policy.linkScan ? { domains: mail.links.slice(0, 32).map(link => {
      const { host, destination } = classifyTarget(link.href);
      if (!host || !destination) return;
      const url = new URL(destination);
      if (!url.username && !url.password) return host;
    }) } : {}),
  }, llm, policy);
}
