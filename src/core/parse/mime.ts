import PostalMime, { type Address as PMAddress, type RawEmail } from 'postal-mime';
import type { Address, Attachment, Config, ParsedMail } from '../types';
import { pickTrustedAuthResults } from './auth-results';
import { extractLinks, htmlToText } from './html';
import { toAddress } from './mail';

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
export async function parseEml(raw: RawEmail, config: Pick<Config, 'trustedAuthservIds' | 'internalNetworks'>): Promise<ParsedMail> {
  const email = await PostalMime.parse(raw);

  const headers = email.headers.map((h) => ({ key: h.key, value: h.value }));
  const html = email.html ?? null;
  const text = email.text?.trim() ? email.text : html ? htmlToText(html) : '';

  const attachments: Attachment[] = email.attachments.map((a) => {
    const content = toBytes(a.content);
    return {
      filename: a.filename ?? '',
      mimeType: a.mimeType.toLowerCase(),
      size: content.byteLength,
      content,
    };
  });

  return {
    source: 'eml',
    from: flatten(email.from)[0] ?? null,
    replyTo: flatten(email.replyTo),
    to: flatten(email.to),
    returnPath: email.returnPath?.toLowerCase() ?? null,
    subject: email.subject ?? '',
    date: email.date ?? null,
    headers,
    text,
    html,
    links: extractLinks(html, text),
    attachments,
    auth: pickTrustedAuthResults(headers, config),
  };
}
