import type { RawEmail } from 'postal-mime';

export const MAX_MAIL_SOURCE_BYTES = 8 * 1024 * 1024;
export const MAIL_SOURCE_TIMEOUT_MS = 15_000;

type Prefix = { bytes: Uint8Array; clipped: boolean };

export async function sourcePrefix(raw: RawEmail, limit: number): Promise<Prefix> {
  if (typeof raw === 'string') {
    const encoder = new TextEncoder();
    if (raw.length <= limit / 3) return { bytes: encoder.encode(raw), clipped: false };
    const bytes = new Uint8Array(limit);
    const { read, written } = encoder.encodeInto(raw.slice(0, limit), bytes);
    return { bytes: bytes.subarray(0, written), clipped: read !== raw.length };
  }
  if (ArrayBuffer.isView(raw)) {
    return { bytes: new Uint8Array(raw.buffer, raw.byteOffset, Math.min(raw.byteLength, limit)), clipped: raw.byteLength > limit };
  }
  if (raw instanceof ArrayBuffer) {
    return { bytes: new Uint8Array(raw, 0, Math.min(raw.byteLength, limit)), clipped: raw.byteLength > limit };
  }
  if (raw instanceof Blob) {
    return { bytes: new Uint8Array(await raw.slice(0, limit).arrayBuffer()), clipped: raw.size > limit };
  }
  const reader = raw.getReader();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      (async (): Promise<Prefix> => {
        const chunks: Uint8Array[] = [];
        let total = 0;
        let clipped = false;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          const chunk = value.subarray(0, Math.max(0, limit - total));
          if (chunk.byteLength) chunks.push(chunk);
          total += value.byteLength;
          if (total > limit) { clipped = true; break; }
        }
        const bytes = new Uint8Array(Math.min(total, limit));
        let offset = 0;
        for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
        return { bytes, clipped };
      })(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('Mail source read timed out')), MAIL_SOURCE_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(timer);
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
