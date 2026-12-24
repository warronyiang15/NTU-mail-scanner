import { SCORING } from '../core/score';
import { isLinkPrivacy, isPrivacySignal, PIXEL_ID } from '../core/checks/privacy';
import type { Level } from '../core/types';
import type { BadgeState } from '../ui/badge';

/** What the list scanner knows about one mail */
export interface ListEntry {
  state: BadgeState;
  /** Decoded subject of the downloaded mail; empty until scanned */
  subject: string;
  /** Issued only for a completed row that is still eligible on the current page. */
  previewId?: string;
}

/** Status of the message list on screen, shown in the popup */
export interface ListStatus {
  enabled: boolean;
  /** Folder name as shown in WebMail, e.g. "收件匣" */
  mailboxLabel: string;
  /** Unread mails eligible for scanning on the current page */
  total: number;
  unreadUnknown: boolean;
  scanned: number;
  pending: number;
  errors: number;
  levels: Record<Level, number>;
  /** Scanned mails without a trusted SPF/DKIM/DMARC or SMTP-auth result */
  unverified: number;
  /** Completed scans with incomplete source or analysis coverage */
  partial: number;
  withRemoteResources: number;
  withPossiblePixels: number;
  withLinkPrivacy: number;
  /** Highest-scoring mails at "caution" or above, at most 5 */
  top: Array<{ subject: string; score: number; level: Level }>;
  previews: Array<{ id: string; subject: string; level: Level; partial: boolean; privacy?: 'remote' | 'pixel' | 'link';
    vt?: Extract<BadgeState, { kind: 'done' }>['vt'] }>;
}

/** Summarize the entries of the mails on screen (undefined = not scanned yet). */
export function summarizeList(
  entries: Array<ListEntry | undefined>,
  enabled: boolean,
  mailboxLabel: string,
  unreadUnknown = false,
): ListStatus {
  const status: ListStatus = {
    enabled,
    mailboxLabel,
    total: entries.length,
    unreadUnknown,
    scanned: 0,
    pending: 0,
    errors: 0,
    levels: { safe: 0, caution: 0, danger: 0 },
    unverified: 0,
    partial: 0,
    withRemoteResources: 0,
    withPossiblePixels: 0,
    withLinkPrivacy: 0,
    top: [],
    previews: [],
  };
  if (!enabled) return status;
  const risky: ListStatus['top'] = [];

  for (const e of entries) {
    if (!e || e.state.kind === 'pending') {
      status.pending++;
      continue;
    }
    if (e.state.kind === 'error') {
      status.errors++;
      continue;
    }
    const v = e.state.verdict;
    const subject = e.subject.slice(0, 160);
    status.scanned++;
    status.levels[v.level]++;
    if (e.state.partial) status.partial++;
    const remote = v.signals.some(s => s.category === 'content' && isPrivacySignal(s));
    const links = v.signals.some(isLinkPrivacy);
    if (links) status.withLinkPrivacy++;
    const pixel = v.signals.some(s => s.id === PIXEL_ID);
    if (remote) status.withRemoteResources++;
    if (pixel) status.withPossiblePixels++;
    if (e.previewId) status.previews.push({
      id: e.previewId, subject, level: v.level, partial: e.state.partial,
      privacy: pixel ? 'pixel' : links ? 'link' : remote ? 'remote' : undefined,
      ...(e.state.vt ? { vt: e.state.vt } : {}),
    });
    if (!v.authChecked) status.unverified++;
    if (v.score >= SCORING.thresholds.caution) risky.push({ subject, score: v.score, level: v.level });
  }

  status.top = risky.sort((a, b) => b.score - a.score).slice(0, 5);
  return status;
}
