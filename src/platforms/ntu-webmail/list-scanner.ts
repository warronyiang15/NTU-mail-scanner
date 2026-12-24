import { DEFAULT_CONFIG, DEFAULT_POLICY, samePolicy, type ScanPolicy } from '../../core/config';
import { scanMail } from '../../core/engine';
import { startReports, verifyAttachments } from '../../reputation/client';
import { sha256 } from '../../reputation/policy';
import { flagged, HOURLY_LIMIT_REASON, type Item } from '../../reputation/types';
import { parseEml } from '../../core/parse/mime';
import { buildPreview, containerNotice, MIME_UNAVAILABLE } from '../../core/preview';
import { isHtmlWarning } from '../../core/checks/active-html';
import { isMissingAuthWarning } from '../../core/checks/auth';
import { isPrivacySignal } from '../../core/checks/privacy';
import { createBadge, setBadge } from '../../ui/badge';
import { summarizeList, type ListEntry, type ListStatus } from '../list-status';
import type { PreviewResponse } from '../messages';
import { createQueue } from '../queue';
import { fetchRawMail } from './fetch-raw';
import { messageRowState, rowShowsSubject, uidFromRowId } from './roundcube';
import { requestLlmScore } from '../../llm/client';
import type { LlmReport } from '../../llm/types';

const MAX_BYTES = 256 * 1024;
const CONCURRENCY = 2;
const BADGE = '[data-ntu-mail-scanner-badge]';

interface EligibleRow {
  row: HTMLTableRowElement;
  mbox: string;
  uid: string;
  key: string;
  subjectText: string;
}

interface ActiveRow extends EligibleRow {
  stopReports?: ReturnType<typeof startReports>;
  reports?: Item[];
  llm?: LlmReport;
  fingerprint?: Promise<string>;
  canShowReports?: boolean;
  badge?: HTMLElement;
  entry?: ListEntry;
  queued?: boolean;
  previewId?: string;
  previewJob?: {
    promise: Promise<PreviewResponse>;
    finish: (result: PreviewResponse) => void;
  };
}

function readList() {
  const table = document.querySelector('#messagelist');
  if (!table) return null;

  const selected = document.querySelector<HTMLAnchorElement>('#mailboxlist li.selected > a');
  const params = new URL(location.href).searchParams;
  const linkedMailbox = new URLSearchParams(selected?.search).get('_mbox');
  const mbox = selected?.getAttribute('rel') || linkedMailbox || params.get('_mbox') || 'INBOX';
  const page = params.get('_page') ?? '';
  const rows: EligibleRow[] = [];
  let recognized = false;
  const candidates = table.querySelectorAll<HTMLTableRowElement>('tbody tr');

  for (const row of candidates) {
    const state = messageRowState(row.className);
    if (state === 'unknown') continue;
    recognized = true;
    if (state !== 'unread' || row.hidden || row.style.display === 'none') continue;
    const uid = uidFromRowId(row.id);
    // A folder's IMAP UIDs are numeric. Composite search-result IDs can name other folders.
    if (!uid || !/^[1-9]\d{0,9}$/.test(uid) || Number(uid) > 0xffffffff) continue;

    const link = row.querySelector<HTMLAnchorElement>('td.subject a');
    const linkParams = new URLSearchParams(link?.search);
    // During a folder switch, the selected folder and rendered rows may update separately.
    if (linkParams.has('_mbox') && linkParams.get('_mbox') !== mbox) continue;
    const linkedUid = linkParams.get('_uid') ?? linkParams.get('_draft_uid');
    if (linkedUid !== null && linkedUid !== uid) continue;

    const subject = link ?? row.querySelector('td.subject') ?? row;
    rows.push({ row, mbox, uid, key: JSON.stringify([mbox, uid]), subjectText: subject.textContent ?? '' });
  }

  return { table, selected, mbox, page, rows, unreadUnknown: candidates.length > 0 && !recognized };
}

function mailboxLabel(list: NonNullable<ReturnType<typeof readList>>): string {
  const copy = list.selected?.cloneNode(true) as HTMLElement | undefined;
  copy?.querySelectorAll('.unreadcount').forEach((e) => e.remove());
  return copy?.textContent?.trim() || list.mbox;
}

/** Only Roundcube's mutations can change row eligibility. Badge updates must not queue scans. */
function isListMutation(mutation: MutationRecord): boolean {
  if (mutation.target instanceof Element && mutation.target.closest(BADGE)) return false;
  if (mutation.type !== 'childList') return true;
  const nodes = [...mutation.addedNodes, ...mutation.removedNodes];
  return nodes.some((node) => !(node instanceof Element && node.matches(BADGE)));
}

function mailboxChanged(mutation: MutationRecord): boolean {
  const { target, attributeName, oldValue } = mutation;
  if (!(target instanceof Element)) return false;
  if (attributeName === 'class' && target.matches('#mailboxlist li')) {
    return Boolean(oldValue?.split(/\s+/).includes('selected')) !== target.classList.contains('selected');
  }
  return (attributeName === 'rel' || attributeName === 'href') && target.matches('#mailboxlist li.selected > a');
}

function rowChanged(row: HTMLTableRowElement, mutation: MutationRecord): boolean {
  if ([...mutation.removedNodes].some((node) => node.contains(row))) return true;
  if (mutation.target !== row) return false;
  if (mutation.attributeName === 'class') return messageRowState(mutation.oldValue ?? '') !== messageRowState(row.className);
  return mutation.attributeName === 'id' || mutation.attributeName === 'hidden'
    || (mutation.attributeName === 'style' && /\bdisplay\s*:\s*none\b/i.test(mutation.oldValue ?? ''));
}

const errorEntry = (reason: string): ListEntry => ({ state: { kind: 'error', reason }, subject: '' });

export interface ListScanner {
  setEnabled(on: boolean, policy?: ScanPolicy): void;
  status(): ListStatus | null;
  preview(id: string): Promise<PreviewResponse>;
  reports(id: string, reload?: boolean): Item[];
  llmReport(id: string): LlmReport | undefined;
}

/** Pre-scan the current top-frame list, with a shared two-request queue for scans and previews. */
export function createListScanner(): ListScanner | null {
  if (window.top !== window) return null;

  let enabled = false;
  let policy = DEFAULT_POLICY;
  const cache = new Map<string, ListEntry>();
  const active = new Map<HTMLTableRowElement, ActiveRow>();
  const queue = createQueue(CONCURRENCY);
  const llmQueue = createQueue(1);
  let previous: ReturnType<typeof readList> = null;
  let observer: MutationObserver | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const checkUnreadWithLlm = () => !!(policy.llm?.enabled && policy.llm.unread);

  function retire(job: ActiveRow): void {
    job.stopReports?.();
    active.delete(job.row);
    job.badge?.remove();
    job.previewJob?.finish({ ok: false, error: 'stale' });
  }

  function renderBadge(job: ActiveRow): void {
    if (!job.badge?.isConnected) {
      const slot = job.row.querySelector('td.subject') ?? job.row.cells[1] ?? job.row.cells[0];
      if (!slot) return;
      job.badge = createBadge();
      job.badge.setAttribute('data-ntu-mail-scanner-badge', '');
      slot.prepend(job.badge);
    }
    setBadge(job.badge, job.entry?.state ?? { kind: 'pending' });
    if (job.llm) {
      const label = job.llm.state === 'done' ? `${job.llm.score}/10` : job.llm.state === 'pending' ? '分析中…' : '請見純文字預覽';
      job.badge.title += `\nOpenAI 檢查：${label}`;
    }
  }

  function refresh(mutations = observer?.takeRecords() ?? []): ReturnType<typeof readList> {
    const list = readList();
    if (!enabled) return list;

    const eligible = new Map(list?.rows.map((row) => [row.row, row]));
    const contextChanged = previous?.table !== list?.table || previous?.mbox !== list?.mbox
      || previous?.page !== list?.page || mutations.some(mailboxChanged);
    previous = list;

    for (const job of active.values()) {
      const current = eligible.get(job.row);
      if (contextChanged || current?.key !== job.key || current.subjectText !== job.subjectText
        || mutations.some((mutation) => rowChanged(job.row, mutation))) retire(job);
    }

    let added = false;
    for (const row of eligible.values()) {
      if (active.has(row.row)) continue;
      const job: ActiveRow = { ...row };
      const cached = cache.get(row.key);
      if (!policy.vt?.enabled && !checkUnreadWithLlm() && cached && rowShowsSubject(row.subjectText, cached.subject)) job.entry = cached;
      active.set(row.row, job);
      added = true;
    }
    if (added || mutations.some(isListMutation)) {
      clearTimeout(timer);
      timer = setTimeout(scanRows, 300);
    }
    return list;
  }

  function isCurrent(job: ActiveRow): boolean {
    refresh();
    return enabled && active.get(job.row) === job;
  }

  async function scan(job: ActiveRow): Promise<void> {
    let entry: ListEntry;
    try {
      if (!isCurrent(job)) return;
      const raw = await fetchRawMail({ uid: job.uid, mbox: job.mbox, action: 'list' }, { maxBytes: MAX_BYTES });
      if (!isCurrent(job)) return;
      if (raw) {
        const mail = await parseEml(raw, DEFAULT_CONFIG, { sourceCapped: raw.byteLength >= MAX_BYTES, verifyFiles: verifyAttachments(policy) });
        if (!isCurrent(job)) return;
        if (rowShowsSubject(job.subjectText, mail.subject)) {
          const analysis = scanMail(mail, policy);
          const { verdict, coverage, disabled, attachments } = analysis;
          const partial = coverage.length > 0;
          const containerNotices = [...new Set(attachments.map(containerNotice).filter(Boolean))];
          const mimeUnavailable = coverage.includes('mime-unavailable');
          entry = { subject: mail.subject, state: { kind: 'done', verdict, partial, disabled, containerNotices, mimeUnavailable } };
          if (policy.vt?.enabled || checkUnreadWithLlm()) job.fingerprint = sha256(raw).catch(() => '');
          if (policy.vt?.enabled) {
            job.entry = entry;
            job.stopReports = startReports(mail, policy, 'list', job.mbox + '/' + job.uid, () => isCurrent(job), items => {
              if (entry.state.kind !== 'done') return;
              job.reports = items;
              entry.state.vt = items.some(flagged) ? 'flagged' : items.some(i => i.state === 'ask') ? 'ask' : items.some(i => i.state === 'pending') ? 'pending'
                : items.some(i => i.reason === HOURLY_LIMIT_REASON) ? 'hourly-limit'
                : items.some(i => i.state === 'skipped' || i.state === 'failed') ? 'skipped' : undefined;
              renderBadge(job);
            });
          }
          if (checkUnreadWithLlm()) {
            job.llm = { state: 'pending' };
            const currentPolicy = policy;
            llmQueue.push(async () => {
              if (!isCurrent(job)) return;
              const report = await requestLlmScore(mail, analysis, currentPolicy, job.mbox + '/' + job.uid, 'list')
                .catch((): LlmReport => ({ state: 'failed' }));
              if (isCurrent(job)) {
                job.llm = report;
                renderBadge(job);
              }
            });
          }
        } else {
          entry = errorEntry('無法確認下載到的是這封信');
        }
      } else {
        entry = errorEntry('無法下載原始信');
      }
    } catch {
      entry = errorEntry('掃描失敗');
    } finally {
      job.queued = false;
    }
    if (!isCurrent(job)) return;
    job.entry = entry;
    if (entry.state.kind === 'done' && !policy.vt?.enabled && !checkUnreadWithLlm()) cache.set(job.key, entry);
    renderBadge(job);
  }

  function scanRows(): void {
    refresh();
    for (const job of active.values()) {
      if (!job.badge?.isConnected) renderBadge(job);
      if (job.entry || job.queued) continue;
      job.queued = true;
      queue.push(() => scan(job));
    }
  }

  async function readPreview(job: ActiveRow, entry: ListEntry): Promise<PreviewResponse> {
    if (!isCurrent(job)) return { ok: false, error: 'stale' };
    const raw = await fetchRawMail({ uid: job.uid, mbox: job.mbox, action: 'list' }, { maxBytes: MAX_BYTES });
    if (!isCurrent(job)) return { ok: false, error: 'stale' };
    if (!raw) return { ok: false, error: 'failed' };
    const mail = await parseEml(raw, DEFAULT_CONFIG, { sourceCapped: raw.byteLength >= MAX_BYTES });
    if (!isCurrent(job) || mail.subject !== entry.subject || !rowShowsSubject(job.subjectText, mail.subject)) {
      return { ok: false, error: 'stale' };
    }

    // Warnings must describe these bytes, even if the earlier scan was incomplete.
    const result = scanMail(mail, policy);
    const { verdict, coverage } = result;
    const preview = buildPreview(mail, coverage.length > 0, result);
    const htmlWarning = verdict.signals.find(isHtmlWarning);
    const shown = new Set(result.attachments.slice(0, preview.filenames.length).flatMap(item => item.signals));
    const notices = new Set<string>();
    if (coverage.includes('mime-unavailable')) notices.add(MIME_UNAVAILABLE);
    for (const s of verdict.signals) {
      if (s === htmlWarning) continue;
      if (s.id.startsWith('content.mime-')) {
        notices.add(s.title);
        if (s.evidence) notices.add(s.evidence);
      } else if (!isPrivacySignal(s) && !shown.has(s)
        && (s.points > 0 || s.category === 'link' || s.category === 'attachment' || isMissingAuthWarning(s))) {
        notices.add(s.title.slice(0, 160));
      }
    }
    const warnings = [...notices].slice(0, 20);
    const privacy = verdict.signals.filter(isPrivacySignal).map(({ title, evidence, category }) => ({ title, evidence, category }));
    job.canShowReports = !!job.fingerprint && await job.fingerprint === await sha256(raw);
    return { ok: true, preview, warnings, privacy, resources: mail.htmlInfo?.privacy.resources,
      ...(htmlWarning ? { htmlWarning: { title: htmlWarning.title, points: htmlWarning.points, evidence: htmlWarning.evidence } } : {}),
      ...(job.canShowReports && job.reports ? { reports: job.reports } : {}),
      ...(job.canShowReports && job.llm ? { llm: job.llm } : {}) };
  }

  return {
    setEnabled(on, next = DEFAULT_POLICY) {
      const changed = !samePolicy(policy, next);
      if (on === enabled && !changed) return;
      if (changed) cache.clear();
      policy = next;
      observer?.disconnect();
      observer = null;
      clearTimeout(timer);
      queue.clear();
      llmQueue.clear();
      for (const job of active.values()) retire(job);
      previous = null;
      enabled = on;
      if (on) {
        observer = new MutationObserver((mutations) => {
          const changes = mutations.filter(isListMutation);
          if (changes.length) refresh(changes);
        });
        observer.observe(document.body, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeOldValue: true,
          attributeFilter: ['class', 'id', 'style', 'hidden', 'rel', 'href'],
        });
        scanRows();
      }
    },

    status() {
      const list = refresh();
      if (!list) return null;
      const entries = list.rows.map(({ row }) => {
        const job = active.get(row);
        if (!job?.entry || job.entry.state.kind !== 'done') return job?.entry;
        job.previewId ??= crypto.randomUUID();
        return { ...job.entry, previewId: job.previewId };
      });
      return summarizeList(entries, enabled, mailboxLabel(list), list.unreadUnknown);
    },

    reports(id, reload = false) {
      refresh();
      const job = [...active.values()].find(row => row.previewId === id);
      if (!enabled || !job?.canShowReports || !job.reports) return [];
      if (reload) job.stopReports?.refresh();
      return job.reports;
    },

    llmReport(id) {
      refresh();
      const job = [...active.values()].find(row => row.previewId === id);
      return enabled && job?.canShowReports ? job.llm : undefined;
    },

    async preview(id) {
      const list = refresh();
      if (!enabled || !list || list.unreadUnknown) return { ok: false, error: 'unavailable' };
      const job = [...active.values()].find((row) => row.previewId === id);
      if (job?.entry?.state.kind !== 'done') return { ok: false, error: 'stale' };
      if (job.previewJob) return job.previewJob.promise;

      const entry = job.entry;
      let finish!: (result: PreviewResponse) => void;
      const promise = new Promise<PreviewResponse>((resolve) => { finish = resolve; });
      job.previewJob = { promise, finish };
      queue.push(async () => {
        try {
          const result = await readPreview(job, entry);
          finish(isCurrent(job) ? result : { ok: false, error: 'stale' });
        } catch {
          finish(isCurrent(job) ? { ok: false, error: 'failed' } : { ok: false, error: 'stale' });
        } finally {
          job.previewJob = undefined;
        }
      });
      return promise;
    },
  };
}
