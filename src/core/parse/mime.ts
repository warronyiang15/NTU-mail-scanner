import PostalMime, { type Address as PMAddress, type RawEmail } from 'postal-mime';
import type { Address, Attachment, Config } from '../types';
import { pickTrustedAuthResults } from './auth-results';
import { inspectHtml, mergeLinks, type MailWithHtml } from './html';
import { toAddress } from './mail';
import { readMimeStructure } from './mime-alternatives';
import { MAX_MAIL_SOURCE_BYTES, sourcePrefix } from './source';

function flatten(list: PMAddress[] | PMAddress | undefined): Address[] {
  if (!list) return [];
  const arr = Array.isArray(list) ? list : [list];
  return arr.flatMap((a) =>
    a.group ? a.group.map((m) => toAddress(m.name, m.address)) : [toAddress(a.name, a.address)],
  );
}

function toBytes(content: ArrayBuffer | Uint8Array | string): Uint8Array {
  if (typeof content === 'string') return new TextEncoder().encode(content);
  return content instanceof Uint8Array ? content : new Uint8Array(content);
}

/** Raw mail (.eml content) → ParsedMail */
export async function parseEml(
  raw: RawEmail, config: Pick<Config, 'trustedAuthservIds' | 'internalNetworks'>, { sourceCapped = false, verifyFiles = false } = {},
): Promise<MailWithHtml> {
  const input = await sourcePrefix(raw, MAX_MAIL_SOURCE_BYTES);
  sourceCapped ||= input.clipped;
  const email = await PostalMime.parse(input.bytes, { maxNestingDepth: 32, maxPartCount: 256, maxHeadersSize: 256 * 1024 });
  const { alternatives, charsets, verified } = await readMimeStructure(input.bytes, email, sourceCapped, verifyFiles);

  const headers = email.headers.map((h) => ({ key: h.key, value: h.value }));
  const html = email.html ?? null;
  const htmlInfo = html ? inspectHtml(html) : undefined;
  const text = email.text?.trim() ? email.text : htmlInfo?.text ?? '';

  const attachments: Attachment[] = email.attachments.map((a, index) => {
    const content = toBytes(a.content);
    const charset = charsets[index];
    return {
      filename: a.filename ?? '',
      mimeType: a.mimeType.toLowerCase(),
      ...(charset !== undefined ? { charset } : {}),
      ...(verified.has(index) ? { verified: true } : {}),
      size: content.byteLength,
      content,
    };
  });

  return {
    source: 'eml',
    ...(sourceCapped ? { sourceCapped } : {}),
    ...(alternatives === undefined ? {} : { alternatives }),
    from: flatten(email.from)[0] ?? null,
    replyTo: flatten(email.replyTo),
    to: flatten(email.to),
    returnPath: email.returnPath?.toLowerCase() ?? null,
    subject: email.subject ?? '',
    date: email.date ?? null,
    headers,
    text,
    html,
    htmlInfo,
    links: mergeLinks(htmlInfo?.anchors ?? [], [email.text, htmlInfo?.unlinkedText].join('\n')),
    attachments,
    auth: pickTrustedAuthResults(headers, config),
  };
}
