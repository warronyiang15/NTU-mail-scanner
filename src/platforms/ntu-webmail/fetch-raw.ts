import { buildRawMailUrl, findRequestToken, looksLikeRawMail, type MessageLocation } from './roundcube';
import { MAIL_SOURCE_TIMEOUT_MS, MAX_MAIL_SOURCE_BYTES } from '../../core/parse/source';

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
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (total < maxBytes) {
    const { done, value } = await reader.read();
    if (done) break;
    const chunk = value.subarray(0, maxBytes - total);
    chunks.push(chunk);
    total += chunk.byteLength;
  }
  if (total >= maxBytes) await reader.cancel().catch(() => {});
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

export interface FetchRawOptions {
  /** Stop after this many bytes (the rest, usually attachments, is not downloaded) */
  maxBytes?: number;
}

/**
 * Download a mail's raw source with the user's session (same-origin request, cookies included).
 * Returns null if the server did not return a mail.
 * Downloading the source does not mark the mail as read (checked on NTU WebMail, 2026-12-17).
 */
export async function fetchRawMail(msg: MessageLocation, opts: FetchRawOptions = {}): Promise<Uint8Array | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), MAIL_SOURCE_TIMEOUT_MS);
  try {
    const maxBytes = Math.min(opts.maxBytes ?? MAX_MAIL_SOURCE_BYTES + 1, MAX_MAIL_SOURCE_BYTES + 1);
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) return null;
    const url = buildRawMailUrl(location.href, msg, pageRequestToken());
    const res = await fetch(url, { credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store', signal: controller.signal });
    const contentType = res.headers.get('content-type') ?? '';
    if (!res.ok || res.redirected || /^(text\/html|application\/xhtml\+xml)\b/i.test(contentType)) {
      await res.body?.cancel();
      return null;
    }
    const bytes = await readUpTo(res, maxBytes);
    const head = new TextDecoder('latin1').decode(bytes.subarray(0, 16 * 1024));
    return looksLikeRawMail(head) ? bytes : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
