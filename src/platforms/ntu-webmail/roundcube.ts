/**
 * Pure helpers for NTU WebMail (Roundcube, elastic skin).
 * No DOM or network here, so they can be unit-tested in Node.
 *
 * How Roundcube shows a mail:
 * - List view:  top page  ?_task=mail&_mbox=INBOX
 *               preview   iframe#messagecontframe → ?_task=mail&_action=preview&_uid=123&_mbox=INBOX&_framed=1
 * - Full view:  top page  ?_task=mail&_action=show&_uid=123&_mbox=INBOX
 * - Raw source: ?_task=mail&_action=viewsource&_uid=123&_mbox=INBOX&_save=1
 *   ("原始格式 (.eml)" in the UI; _save=1 returns the exact bytes as message/rfc822)
 */

/** Actions whose page shows a single mail */
const MESSAGE_ACTIONS = new Set(['preview', 'show']);

export interface MessageLocation {
  uid: string;
  mbox: string;
  action: string;
}

/** If the URL is a page showing one mail, return which mail it is; otherwise null. */
export function parseMessageLocation(url: string): MessageLocation | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  const p = u.searchParams;
  const action = p.get('_action') ?? '';
  const uid = p.get('_uid') ?? '';
  if (p.get('_task') !== 'mail' || !MESSAGE_ACTIONS.has(action) || !uid) return null;
  return { uid, mbox: p.get('_mbox') ?? '', action };
}

/**
 * URL that downloads the raw mail (.eml).
 * `token` is Roundcube's request token; it is added only if the page exposes one.
 */
export function buildRawMailUrl(pageUrl: string, msg: MessageLocation, token?: string | null): string {
  const u = new URL(pageUrl);
  u.search = '';
  u.hash = '';
  const p = u.searchParams;
  p.set('_task', 'mail');
  p.set('_action', 'viewsource');
  p.set('_uid', msg.uid);
  p.set('_mbox', msg.mbox);
  p.set('_save', '1');
  if (token) p.set('_token', token);
  return u.toString();
}

/**
 * Whether a response body looks like a raw mail rather than an HTML page
 * (e.g. the login page after the session expired, or an error page).
 */
export function looksLikeRawMail(head: string): boolean {
  const headers = head.trimStart().split(/\r?\n\r?\n/, 1)[0]!;
  // A raw mail starts with header lines such as "Received:", "From:", "Return-Path:"
  // (no space is required after the colon: "Return-Path:<a@b.c>" is valid too)
  return /^[A-Za-z][A-Za-z0-9-]*:/.test(headers) && /^(from|date|received|message-id):/im.test(headers);
}

/**
 * Find Roundcube's request token in the page's inline scripts.
 * Roundcube writes it as rcmail.set_env({..."request_token":"..."...}). Content scripts run in an
 * isolated world and cannot read window.rcmail, but they can read the script text.
 */
export function findRequestToken(inlineScripts: Iterable<string>): string | null {
  for (const text of inlineScripts) {
    const m = /["']request_token["']\s*:\s*["']([^"']+)["']/.exec(text);
    if (m) return m[1]!;
  }
  return null;
}

/**
 * Message-list row id → mail uid.
 * Roundcube encodes the uid as unpadded base64url after "rcmrow": "rcmrowNDEyNA" → "4124".
 */
export function uidFromRowId(rowId: string): string | null {
  const m = /^rcmrow([A-Za-z0-9_-]+)$/.exec(rowId);
  if (!m) return null;
  const b64 = m[1]!.replace(/-/g, '+').replace(/_/g, '/');
  try {
    const uid = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
    return /^[\x21-\x7e]+$/.test(uid) ? uid : null;
  } catch {
    return null;
  }
}

/** Roundcube marks the message itself on the row; unread children are a separate state. */
export function messageRowState(className: string): 'unread' | 'read' | 'unknown' {
  const classes = className.split(/\s+/);
  if (!classes.includes('message')) return 'unknown';
  return classes.includes('unread') && !classes.includes('unroot') ? 'unread' : 'read';
}

/**
 * Sanity check before showing a list score: does the list row show the subject of the mail
 * we downloaded? Guards against scoring the wrong mail if the folder was detected wrongly.
 */
export function rowShowsSubject(rowText: string, subject: string): boolean {
  const norm = (s: string) => s.replace(/\s+/g, ' ').trim();
  const start = norm(subject).slice(0, 15);
  return start === '' || norm(rowText).includes(start);
}
