import { buildRawMailUrl, findRequestToken, looksLikeRawMail, redactUrl, type MessageLocation } from './roundcube';

/**
 * Roundcube's request token. Without it the server answers "要求檢查失敗" (request check failed).
 * It is either in a hidden form input or in the inline script that calls rcmail.set_env().
 */
export function pageRequestToken(): string | null {
  return (
    document.querySelector<HTMLInputElement>('input[name="_token"]')?.value ??
    findRequestToken([...document.querySelectorAll('script:not([src])')].map((e) => e.textContent ?? ''))
  );
}

/** Read at most maxBytes of a response body, then stop the download. */
async function readUpTo(res: Response, maxBytes: number): Promise<Uint8Array> {
  if (!res.body) return new Uint8Array(await res.arrayBuffer()).slice(0, maxBytes);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (total < maxBytes) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
  }
  if (total >= maxBytes) await reader.cancel().catch(() => {});
  const out = new Uint8Array(Math.min(total, maxBytes));
  let offset = 0;
  for (const c of chunks) {
    const part = c.subarray(0, out.length - offset);
    out.set(part, offset);
    offset += part.byteLength;
    if (offset >= out.length) break;
  }
  return out;
}

export interface FetchRawOptions {
  /** Stop after this many bytes (the rest, usually attachments, is not downloaded) */
  maxBytes?: number;
}

/**
 * Download a mail's raw source with the user's session (same-origin request, cookies included).
 * Returns null and logs diagnostics if the server did not return a mail.
 * Downloading the source does not mark the mail as read (checked on NTU WebMail, 2026-12-17).
 */
export async function fetchRawMail(msg: MessageLocation, opts: FetchRawOptions = {}): Promise<Uint8Array | null> {
  const token = pageRequestToken();
  const url = buildRawMailUrl(location.href, msg, token);
  const res = await fetch(url, { credentials: 'same-origin' });
  const bytes = await readUpTo(res, opts.maxBytes ?? Infinity);
  const head = new TextDecoder('latin1').decode(bytes.subarray(0, 2000));
  if (res.ok && looksLikeRawMail(head)) return bytes;

  // Diagnostics for the developer console, printed as JSON so it can be copied as text.
  // Tokens are redacted so the output can be shared.
  const diagnostics = {
    requestUrl: redactUrl(url),
    tokenFound: Boolean(token),
    status: res.status,
    contentType: res.headers.get('content-type'),
    redirected: res.redirected,
    finalUrl: redactUrl(res.url),
    bodyStart: head.slice(0, 300),
  };
  console.warn(`[ntu-mail-scanner] raw mail request did not return a mail:\n${JSON.stringify(diagnostics, null, 2)}`);
  return null;
}
