import type { ParsedMail } from '../core/types';

/** The mail currently open on the page */
export interface OpenMessage {
  /** Unique id of the mail (used to detect when the user opens a different one) */
  id: string;
  /** The panel is inserted before this element (usually the mail body container) */
  anchor: HTMLElement;
}

/**
 * One adapter per mailbox platform (NTU WebMail, maybe Gmail later).
 * runner.ts handles "detect mail change → get mail → analyze → show panel";
 * an adapter only has to answer these three questions.
 */
export interface MailboxAdapter {
  name: string;
  /** Which mail is open right now? Return null if none is open. */
  getOpenMessage(): OpenMessage | null;
  /** Download the raw mail (.eml) using the user's current login session; return null if not possible. */
  fetchRawEml(msg: OpenMessage): Promise<Uint8Array | ArrayBuffer | string | null>;
  /** Fallback when the raw mail is unavailable: read sender, body, links, etc. from the page. */
  readFromDom(msg: OpenMessage): ParsedMail | null;
}
