import { readHtmlAttachment, readHtmlCharset } from '../parse/html-attachment';
import { MAX_FILE_SAMPLE_BYTES } from './file-type';

export const MAX_HTML_ATTACHMENT_BYTES = 64 * 1024;
export const HTML_PREFIX_BYTES = MAX_FILE_SAMPLE_BYTES;
const CHARSET_PREFIX_BYTES = 1024;
const HTML_START = /<(?:!doctype[\t\n\f\r ]+html|html|head|body|title|meta|script)(?=[\t\n\f\r />])/iy;
const PREFIX_SPACE = /[\t\n\f\r ]*/y;

type Status = 'complete' | 'incomplete' | 'unsupported' | 'limit';

interface HtmlAttachmentInspection {
  candidate: boolean;
  suspicious: boolean;
  status: Status;
}

function bomCharset(bytes: Uint8Array): string | undefined {
  const [first, second, third, fourth] = bytes.subarray(0, 4);
  if ((first === 0xff && second === 0xfe && third === 0 && fourth === 0) ||
    (first === 0 && second === 0 && third === 0xfe && fourth === 0xff)) return 'utf-32';
  if (first === 0xef && second === 0xbb && third === 0xbf) return 'utf-8';
  if (first === 0xff && second === 0xfe) return 'utf-16le';
  if (first === 0xfe && second === 0xff) return 'utf-16be';
}

export function hasHtmlPrefix(bytes: Uint8Array, charset?: string): boolean {
  const bom = bomCharset(bytes);
  if (bom === 'utf-32') return false;
  const encoding = bom ?? (charset && /^utf-16(?:le|be)?$/i.test(charset) ? charset : 'windows-1252');
  const prefix = new TextDecoder(encoding).decode(bytes.subarray(0, HTML_PREFIX_BYTES));
  for (let offset = 0; offset < prefix.length;) {
    PREFIX_SPACE.lastIndex = offset;
    PREFIX_SPACE.exec(prefix);
    offset = PREFIX_SPACE.lastIndex;
    HTML_START.lastIndex = offset;
    if (HTML_START.test(prefix)) return true;
    const comment = prefix.startsWith('<!--', offset);
    if (!comment && !prefix.startsWith('<?xml ', offset)) return false;
    const end = prefix.indexOf(comment ? '-->' : '?>', offset + (comment ? 4 : 6));
    if (end < 0) return false;
    offset = end + (comment ? 3 : 2);
  }
  return false;
}

export function inspectHtmlAttachment(
  content: Uint8Array | null, declared: boolean, charset?: string,
): HtmlAttachmentInspection {
  const candidate = declared || (!!content && hasHtmlPrefix(content, charset));
  const blank = { candidate, suspicious: false };
  if (!candidate) return { ...blank, status: 'complete' };
  if (!content?.length) return { ...blank, status: 'incomplete' };

  const bytes = content.subarray(0, MAX_HTML_ATTACHMENT_BYTES);
  const capped = content.byteLength > bytes.byteLength;
  const encoding = bomCharset(bytes) ?? charset ?? readHtmlCharset(
    new TextDecoder('windows-1252').decode(bytes.subarray(0, CHARSET_PREFIX_BYTES)),
  ) ?? 'utf-8';
  let decoder: TextDecoder;
  try {
    decoder = new TextDecoder(encoding, { fatal: true });
  } catch {
    return { ...blank, status: 'unsupported' };
  }
  let source: string;
  let invalid = false;
  try {
    source = decoder.decode(bytes, { stream: capped });
  } catch {
    invalid = true;
    source = new TextDecoder(encoding).decode(bytes);
  }
  const { suspicious, limited, incomplete } = readHtmlAttachment(source);
  const status = capped || limited ? 'limit' : incomplete || invalid ? 'incomplete' : 'complete';
  return { candidate, suspicious, status };
}
