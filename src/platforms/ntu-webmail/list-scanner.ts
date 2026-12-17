import { DEFAULT_CONFIG } from '../../core/config';
import { analyzeMail } from '../../core/engine';
import { parseEml } from '../../core/parse/mime';
import { createBadge, setBadge, type BadgeState } from '../../ui/badge';
import { summarizeList, type ListEntry, type ListStatus } from '../list-status';
import { createQueue } from '../queue';
import { fetchRawMail } from './fetch-raw';
import { rowShowsSubject, uidFromRowId } from './roundcube';

/**
 * Message-list scanning: score every mail in the list before it is opened, and show the
 * score as a badge in front of its subject. Runs in the top frame of NTU WebMail.
 *
 * - Only the first MAX_BYTES of each mail are downloaded (headers and body text; most
 *   attachments are skipped), so a list score can differ slightly from the opened-mail panel.
 * - At most CONCURRENCY downloads run at once, to keep the load on the mail server low.
 * - Results are cached per page load; re-rendered rows get their badge back from the cache.
 * - Downloading the source does not mark a mail as read (checked on NTU WebMail, 2026-12-17).
 */

const MAX_BYTES = 256 * 1024;
const CONCURRENCY = 2;
const BADGE_ATTR = 'data-ntu-mail-scanner-badge';
const ROWS = '#messagelist tbody tr[id^="rcmrow"]';

/** The selected folder in the folder list (checked on NTU WebMail, 2026-12-17). */
function selectedFolderLink(): HTMLAnchorElement | null {
  return document.querySelector<HTMLAnchorElement>('#mailboxlist li.selected > a');
}

/** IMAP name of the folder whose list is shown, e.g. "INBOX" */
function currentMailbox(): string {
  const a = selectedFolderLink();
  const fromLink = a?.getAttribute('rel') || (a?.href ? new URL(a.href).searchParams.get('_mbox') : null);
  return fromLink || new URL(location.href).searchParams.get('_mbox') || 'INBOX';
}

/** Folder name as shown to the user, e.g. "收件匣" (without the unread count) */
function currentMailboxLabel(): string {
  const a = selectedFolderLink();
  if (!a) return currentMailbox();
  const copy = a.cloneNode(true) as HTMLElement;
  copy.querySelectorAll('.unreadcount').forEach((e) => e.remove());
  return copy.textContent?.trim() || currentMailbox();
}

async function scanOne(mbox: string, uid: string, rowId: string): Promise<ListEntry> {
  try {
    const raw = await fetchRawMail({ uid, mbox, action: 'list' }, { maxBytes: MAX_BYTES });
    if (!raw) return { state: { kind: 'error', reason: '無法下載原始信（細節見 Console）' }, subject: '' };
    const mail = await parseEml(raw, DEFAULT_CONFIG);
    const rowText = document.getElementById(rowId)?.textContent ?? '';
    if (!rowShowsSubject(rowText, mail.subject)) {
      console.warn(`[ntu-mail-scanner] list: downloaded mail does not match row ${rowId} (folder "${mbox}")`);
      return { state: { kind: 'error', reason: '無法確認下載到的是這封信' }, subject: mail.subject };
    }
    const state: BadgeState = {
      kind: 'done',
      verdict: analyzeMail(mail, DEFAULT_CONFIG),
      partial: raw.byteLength >= MAX_BYTES,
    };
    return { state, subject: mail.subject };
  } catch (err) {
    console.warn(`[ntu-mail-scanner] list: scan of ${mbox}/${uid} failed`, err);
    return { state: { kind: 'error', reason: '掃描失敗' }, subject: '' };
  }
}

export interface ListScanner {
  /** Turn list scanning on or off; turning it off removes the badges and stops new downloads. */
  setEnabled(on: boolean): void;
  /** Status of the list on screen, for the popup; null if no message list is shown */
  status(): ListStatus | null;
}

/** Create the list scanner (disabled until setEnabled(true)); null outside the top frame. */
export function createListScanner(): ListScanner | null {
  if (window.top !== window) return null; // the list is only in the top frame

  let enabled = false;
  const cache = new Map<string, ListEntry>();
  const inFlight = new Set<string>();
  const queue = createQueue(CONCURRENCY);
  let observer: MutationObserver | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const badgeOf = (row: Element) => row.querySelector<HTMLElement>(`[${BADGE_ATTR}]`);
  const rowKey = (row: Element, mbox: string) => {
    const uid = uidFromRowId(row.id);
    return uid ? { uid, key: `${mbox}/${uid}` } : null;
  };

  const scanRows = () => {
    if (!enabled) return;
    const rows = document.querySelectorAll<HTMLTableRowElement>(ROWS);
    if (rows.length === 0) return;
    const mbox = currentMailbox();

    for (const row of rows) {
      const id = rowKey(row, mbox);
      if (!id) continue;
      const { uid, key } = id;

      let host = badgeOf(row);
      if (host?.dataset.key === key) continue; // already shown or being scanned
      if (!host) {
        host = createBadge();
        host.setAttribute(BADGE_ATTR, '');
        (row.querySelector('td.subject') ?? row.cells[1] ?? row.cells[0])?.prepend(host);
      }
      host.dataset.key = key;

      const cached = cache.get(key);
      if (cached) {
        setBadge(host, cached.state);
        continue;
      }
      setBadge(host, { kind: 'pending' });
      if (inFlight.has(key)) continue;

      inFlight.add(key);
      const rowId = row.id;
      queue.push(async () => {
        const entry = await scanOne(mbox, uid, rowId);
        cache.set(key, entry);
        inFlight.delete(key);
        if (!enabled) return;
        // The row may have been re-rendered meanwhile: look the badge up again.
        const current = document.getElementById(rowId);
        const badge = current && badgeOf(current);
        if (badge?.dataset.key === key) setBadge(badge, entry.state);
      });
    }
  };

  return {
    setEnabled(on) {
      if (on === enabled) return;
      enabled = on;
      if (on) {
        // The list is loaded and replaced by Roundcube's own scripts (paging, folders, new mail).
        observer = new MutationObserver(() => {
          clearTimeout(timer);
          timer = setTimeout(scanRows, 300);
        });
        observer.observe(document.body, { childList: true, subtree: true });
        scanRows();
      } else {
        observer?.disconnect();
        observer = null;
        clearTimeout(timer);
        queue.clear(); // downloads already running finish and are cached, but nothing new starts
        inFlight.clear();
        document.querySelectorAll(`[${BADGE_ATTR}]`).forEach((e) => e.remove());
      }
    },

    status() {
      const rows = [...document.querySelectorAll(ROWS)];
      if (rows.length === 0 && !document.querySelector('#messagelist')) return null;
      const mbox = currentMailbox();
      const entries = rows.map((row) => {
        const id = rowKey(row, mbox);
        return id ? cache.get(id.key) : undefined;
      });
      return summarizeList(entries, enabled, currentMailboxLabel());
    },
  };
}
