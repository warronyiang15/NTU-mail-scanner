import PostalMime, { type Email, type RawEmail } from 'postal-mime';

export type MimeAlternatives = { plain: string; html: string } | 'unavailable';

const MAX_BYTES = 256 * 1024;
const MAX_VERIFICATION_BYTES = 6 * 1024 * 1024;
const MAX_DEPTH = 8;
const MAX_PARTS = 100;
const MAX_MESSAGE_HEADERS = 64 * 1024;
const MAX_PART_HEADERS = 16 * 1024;
const STRUCTURAL_HEADERS = new Set(['content-type', 'content-disposition', 'content-transfer-encoding']);
const MULTIPART = /^multipart\//i;
const MULTIPART_HEADER = /^(?:\([^()]*\)[ \t]*)*multipart\//i;
const ALTERNATIVE_HEADER = /^(?:\([^()]*\)[ \t]*)*multipart\/alternative(?=[ \t;(]|$)/i;
const TOKEN = "[a-z0-9!#$%&'*+.^_`|~-]+";
const MEDIA_VALUE = new RegExp(`^(${TOKEN}(?:/${TOKEN})?)[ \\t]*`, 'i');
const PARAMETER = new RegExp(`;[ \\t]*(${TOKEN})[ \\t]*=[ \\t]*(?:"((?:[^"\\\\\\x00-\\x08\\x0a-\\x1f\\x7f]|\\\\[ \\t!-~])*)"|(${TOKEN}))[ \\t]*`, 'iy');
const BOUNDARY = /^[0-9a-z'()+_,./:=? -]{0,69}[0-9a-z'()+_,./:=?-]$/i;
const OPEN_OR_CLOSE = /^(--)?[ \t]*$/;
const MALFORMED_DELIMITER = /^(--)?[ \t]*\r+$/;

type Span = { start: number; end: number };
type Structure = { value: string; params: Map<string, string> };
type Part = {
  type: string;
  params: Map<string, string>;
  encoding: string;
  inline: boolean;
  attachment: boolean;
  body: number;
};

async function sourcePrefix(raw: RawEmail, limit: number): Promise<{ bytes: Uint8Array; clipped: boolean } | undefined> {
  if (typeof raw === 'string') {
    const encoder = new TextEncoder();
    if (raw.length <= limit / 3) return { bytes: encoder.encode(raw), clipped: false };
    const bytes = new Uint8Array(limit);
    const { read, written } = encoder.encodeInto(raw.slice(0, limit), bytes);
    return { bytes: bytes.subarray(0, written), clipped: read !== raw.length };
  }
  if (ArrayBuffer.isView(raw)) {
    const bytes = new Uint8Array(raw.buffer, raw.byteOffset, Math.min(raw.byteLength, limit));
    return { bytes, clipped: raw.byteLength > limit };
  }
  if (raw instanceof ArrayBuffer) {
    return { bytes: new Uint8Array(raw, 0, Math.min(raw.byteLength, limit)), clipped: raw.byteLength > limit };
  }
  if (raw instanceof Blob) {
    const bytes = new Uint8Array(await raw.slice(0, limit).arrayBuffer());
    return { bytes, clipped: raw.size > limit };
  }
}

function parseStructured(header: string): Structure | undefined {
  const head = MEDIA_VALUE.exec(header);
  if (!head) return;
  const params = new Map<string, string>();
  PARAMETER.lastIndex = head[0].length;
  while (PARAMETER.lastIndex < header.length) {
    const match = PARAMETER.exec(header);
    if (!match) return;
    const key = match[1]!.toLowerCase();
    if (params.has(key)) return;
    params.set(key, match[2]?.replace(/\\(.)/g, '$1') ?? match[3]!);
  }
  return { value: head[1]!.toLowerCase(), params };
}

function readPart(source: string, { start, end }: Span, maxHeaderBytes = MAX_PART_HEADERS): Part | undefined {
  const headerLimit = Math.min(end, start + maxHeaderBytes);
  const fields = new Map<string, string>();
  let current = '';
  let body: number | undefined;
  for (let cursor = start; cursor < headerLimit;) {
    const newline = source.indexOf('\n', cursor);
    if (newline < 0 || newline >= headerLimit) return;
    const line = source.slice(cursor, source[newline - 1] === '\r' ? newline - 1 : newline);
    cursor = newline + 1;
    if (!line) {
      body = cursor;
      break;
    }
    if (/[\x00-\x08\x0a-\x1f\x7f]/.test(line)) return;
    if (/^[ \t]/.test(line)) {
      if (!current) return;
      if (fields.has(current)) fields.set(current, fields.get(current) + line);
      continue;
    }
    const field = /^([!-9;-~]+):([\s\S]*)$/.exec(line);
    if (!field) return;
    current = field[1]!.toLowerCase();
    if (!STRUCTURAL_HEADERS.has(current)) continue;
    if (fields.has(current)) return;
    fields.set(current, field[2]!);
  }
  if (body === undefined || [...fields.values()].some(value => value.length > MAX_PART_HEADERS)) return;

  const trim = (name: string) => {
    const value = fields.get(name);
    if (value === undefined) return;
    let end = value.length;
    while (value[end - 1] === ' ' || value[end - 1] === '\t') end--;
    return value.slice(0, end).replace(/^[ \t]+/, '');
  };
  const disposition = parseStructured(trim('content-disposition') ?? 'inline');
  if (!disposition) return;
  const type = parseStructured(trim('content-type') ?? 'text/plain');
  if (!type?.value.includes('/')) return;
  const named = [...disposition.params.keys(), ...type.params.keys()].some(key => /^(?:filename|name)(?:\*|$)/.test(key));
  return {
    type: type.value,
    params: type.params,
    encoding: (trim('content-transfer-encoding') ?? '8bit').toLowerCase(),
    inline: disposition.value === 'inline' && !named,
    attachment: disposition.value === 'attachment',
    body,
  };
}

function splitMultipart(source: string, body: Span, boundary: string) {
  const parts: Span[] = [];
  const marker = '--' + boundary;
  let start: number | undefined;
  for (let cursor = body.start; cursor < body.end;) {
    const newline = source.indexOf('\n', cursor);
    const hasNewline = newline >= 0 && newline < body.end;
    const end = hasNewline && source[newline - 1] === '\r' ? newline - 1 : hasNewline ? newline : body.end;
    const next = hasNewline ? newline + 1 : body.end;
    if (source.startsWith(marker, cursor) && cursor + marker.length <= end) {
      const suffix = source.slice(cursor + marker.length, end);
      if (MALFORMED_DELIMITER.test(suffix)) {
        if (start !== undefined) parts.push({ start, end: cursor });
        return { parts };
      }
      const delimiter = OPEN_OR_CLOSE.exec(suffix);
      if (delimiter) {
        if (start !== undefined) parts.push({ start, end: cursor });
        if (delimiter[1] || !hasNewline || parts.length >= MAX_PARTS) {
          return { parts, close: delimiter[1] && start !== undefined ? next : undefined };
        }
        start = next;
      }
    }
    cursor = next;
  }
  if (start !== undefined) parts.push({ start, end: body.end });
  return { parts };
}

function supportedText(source: string, part: Part, end: number): boolean {
  if (!part.inline || (part.type !== 'text/plain' && part.type !== 'text/html')) return false;
  if ([...part.params.keys()].some(key => /^(?:charset|format|delsp)\*/.test(key))) return false;
  const charset = part.params.get('charset');
  if (charset !== undefined) {
    try {
      if (!/^[a-z0-9._:-]+$/i.test(charset)) return false;
      const { encoding } = new TextDecoder(charset);
      if (encoding.startsWith('utf-16') && !/^utf-16(?:le|be)?$/i.test(charset)) return false;
    } catch {
      return false;
    }
  }

  return supportedTransfer(source, part, end);
}

function supportedTransfer(source: string, part: Part, end: number) {
  // The newline introducing the next delimiter belongs to that delimiter.
  if (source[end - 1] === '\n') end -= source[end - 2] === '\r' ? 2 : 1;
  const body = source.slice(part.body, end);
  if (!body || /\r(?!\n)/.test(body)) return false;
  switch (part.encoding) {
    case 'base64': {
      const compact = body.replace(/[ \t\r\n]/g, '');
      return compact.length > 0 && compact.length % 4 === 0 &&
        /^[a-zA-Z0-9+/]*(?:[AQgw]==|[AEIMQUYcgkosw048]=)?$/.test(compact);
    }
    case 'quoted-printable':
      return !/[^\x09\x0a\x0d\x20-\x7e]|=(?![0-9a-f]{2}|[ \t]*\r?\n)/i.test(body);
    case '7bit':
      return !/[^\x01-\x7f]/.test(body);
    case '8bit':
    case 'binary':
      return true;
    default:
      return false;
  }
}

export function declaredCharset(contentType: string) {
  if (contentType.length > MAX_PART_HEADERS || !contentType.includes(';')) return;
  return parseStructured(contentType.trim())?.params.get('charset');
}

interface MimeStructure {
  alternatives?: MimeAlternatives;
  charsets: (string | undefined)[];
  verified: Set<number>;
}

export async function readMimeStructure(raw: RawEmail, email: Email, sourceCapped: boolean, verifyFiles = false): Promise<MimeStructure> {
  const types = email.headers.filter(header => header.key === 'content-type').map(header => header.value);
  const result: MimeStructure = { charsets: [], verified: new Set() };
  const verify = verifyFiles && !sourceCapped && email.attachments.length > 0;
  if (!types.some(type => MULTIPART_HEADER.test(type))) {
    if (types.length === 1 && email.attachments.length === 1 && types[0]!.length <= MAX_PART_HEADERS) {
      const type = parseStructured(types[0]!.trim());
      if (type?.value === email.attachments[0]!.mimeType) {
        result.charsets.push(type.params.get('charset'));
        if (verify && email.attachments[0]!.disposition === 'attachment') {
          const input = await sourcePrefix(raw, MAX_VERIFICATION_BYTES);
          if (input && !input.clipped) {
            const source = new TextDecoder('windows-1252').decode(input.bytes);
            const part = readPart(source, { start: 0, end: source.length }, MAX_MESSAGE_HEADERS);
            if (part?.attachment && supportedTransfer(source, part, source.length)) result.verified.add(0);
          }
        }
      }
    }
    return result;
  }
  if (types.some(type => ALTERNATIVE_HEADER.test(type))) result.alternatives = 'unavailable';
  const attachments: Part[] = [];
  const verified = new Set<Part>();
  try {
    const input = await sourcePrefix(raw, verify ? MAX_VERIFICATION_BYTES : MAX_BYTES);
    if (!input) return result;
    const { bytes, clipped } = input;
    // A single-byte view retains the byte offsets needed for PostalMime's isolated parse.
    const source = new TextDecoder('windows-1252').decode(bytes);
    let candidate: Span | undefined;
    let groups = 0;
    let count = 0;
    function walk(part: Part, span: Span, path: string[], eligible: boolean): boolean {
      if (part.attachment && !MULTIPART.test(part.type)) {
        attachments.push(part);
        if (verify && !clipped && supportedTransfer(source, part, span.end)) verified.add(part);
      }
      if (!part.inline || !MULTIPART.test(part.type)) return true;
      const alternative = part.type === 'multipart/alternative';
      if (alternative) {
        result.alternatives = 'unavailable';
        groups++;
      }
      const boundary = part.params.get('boundary');
      if (path.length >= MAX_DEPTH || count >= MAX_PARTS || !boundary || !BOUNDARY.test(boundary) ||
          [...part.params.keys()].some(key => key.startsWith('boundary*')) ||
          path.some(outer => boundary.startsWith(outer)) ||
          !['7bit', '8bit', 'binary'].includes(part.encoding)) return false;
      const { parts, close } = splitMultipart(source, { start: part.body, end: span.end }, boundary);
      let complete = close !== undefined;
      const kinds = new Set<string>();
      for (const child of parts) {
        if (++count > MAX_PARTS) return false;
        const info = readPart(source, child);
        if (!info) {
          complete = false;
          continue;
        }
        if (alternative && bytes.length <= MAX_BYTES && supportedText(source, info, child.end)) kinds.add(info.type);
        if (!walk(info, child, [...path, boundary], eligible && part.type === 'multipart/mixed')) complete = false;
      }
      if (alternative && eligible && complete && parts.length === 2 && kinds.size === 2 && close !== undefined) {
        candidate = { start: span.start, end: close };
      }
      return complete;
    }

    const span = { start: 0, end: source.length };
    const root = readPart(source, span, MAX_MESSAGE_HEADERS);
    if (root && !root.inline) return result;
    const complete = root && walk(root, span, [], true);
    // PostalMime drops MIME parameters. Only align explicit attachments when their types match in order.
    if (attachments.length && email.attachments.length <= MAX_PARTS) {
      let index = 0;
      const charsets = email.attachments.map((file, position) => {
        if (file.disposition !== 'attachment') return;
        const part = attachments[index++];
        if (complete && part?.type === file.mimeType && verified.has(part)) result.verified.add(position);
        return part?.type === file.mimeType ? part.params.get('charset') : undefined;
      });
      if (index === attachments.length) result.charsets = charsets;
      else result.verified.clear();
    }
    if (!complete || !candidate || groups !== 1 || clipped || sourceCapped) return result;

    // This range contains only the two verified siblings. PostalMime can supply each directly.
    const decoded = candidate.start === 0 ? email : await PostalMime.parse(bytes.subarray(candidate.start, candidate.end), {
      maxPartCount: 3, maxNestingDepth: 1, maxHeadersSize: MAX_PART_HEADERS * 3,
    });
    if (!decoded.text?.trim() || !decoded.html?.trim() || /[\u0000\ufffd]/.test(decoded.text) || /[\u0000\ufffd]/.test(decoded.html)) {
      return result;
    }
    result.alternatives = { plain: decoded.text, html: decoded.html };
    return result;
  } catch {
    return result;
  }
}
