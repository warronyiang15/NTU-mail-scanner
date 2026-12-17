import { SCORING } from '../core/score';
import type { Level } from '../core/types';
import type { BadgeState } from '../ui/badge';

/** What the list scanner knows about one mail */
export interface ListEntry {
  state: BadgeState;
  /** Decoded subject of the downloaded mail; empty until scanned */
  subject: string;
}

/** Status of the message list on screen, shown in the popup */
export interface ListStatus {
  enabled: boolean;
  /** Folder name as shown in WebMail, e.g. "收件匣" */
  mailboxLabel: string;
  /** Mails in the list on screen */
  total: number;
  scanned: number;
  pending: number;
  errors: number;
  levels: Record<Level, number>;
  /** Scanned mails without a trusted SPF/DKIM/DMARC or SMTP-auth result */
  unverified: number;
  /** Highest-scoring mails at "caution" or above, at most 5 */
  top: Array<{ subject: string; score: number; level: Level }>;
}

/** Summarize the entries of the mails on screen (undefined = not scanned yet). */
export function summarizeList(
  entries: Array<ListEntry | undefined>,
  enabled: boolean,
  mailboxLabel: string,
): ListStatus {
  const status: ListStatus = {
    enabled,
    mailboxLabel,
    total: entries.length,
    scanned: 0,
    pending: 0,
    errors: 0,
    levels: { safe: 0, caution: 0, danger: 0 },
    unverified: 0,
    top: [],
  };
  const risky: ListStatus['top'] = [];

  for (const e of entries) {
    if (!e || e.state.kind === 'pending') {
      if (enabled) status.pending++;
      continue;
    }
    if (e.state.kind === 'error') {
      status.errors++;
      continue;
    }
    const v = e.state.verdict;
    status.scanned++;
    status.levels[v.level]++;
    if (!v.authChecked) status.unverified++;
    if (v.score >= SCORING.thresholds.caution) risky.push({ subject: e.subject, score: v.score, level: v.level });
  }

  status.top = risky.sort((a, b) => b.score - a.score).slice(0, 5);
  return status;
}
