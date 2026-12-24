import { bindPreviews } from './preview';
import { bindReputation } from './reputation';
import { bindLlm } from './llm';
import { showLlmScore } from '../llm/client';
import { startReports, verifyAttachments } from '../reputation/client';
import { showReports } from '../ui/reputation';
import { DEFAULT_CONFIG, samePolicy } from '../core/config';
import { parseEml } from '../core/parse/mime';
import { MAX_MAIL_SOURCE_BYTES } from '../core/parse/source';
import type { Level } from '../core/types';
import type { ListStatus } from '../platforms/list-status';
import { STATUS_REQUEST, type StatusRequest, type StatusResponse } from '../platforms/messages';
import { DEFAULT_SETTINGS, loadSettings, onSettingsChanged, saveSettings, type Settings, type LocalKey } from '../platforms/settings';
import { createPanelRoot, renderAnalysis } from '../ui/render';

const WEBMAIL_URL = 'https://wmail1.cc.ntu.edu.tw/rc/';
const LEVEL_LABEL: Record<Level, string> = { danger: '危險', caution: '注意', safe: '低分' };

const $ = <T extends HTMLElement>(sel: string) => document.querySelector<T>(sel)!;

/** Build an element; text always goes in via textContent (never innerHTML). */
function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  cls?: string,
  ...children: Array<Node | string>
): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  e.append(...children);
  return e;
}

// ───────────────────────── Status ─────────────────────────

/** Ask the active tab's top frame for its status; null if it is not an NTU WebMail tab. */
async function queryStatus(tabId: number): Promise<StatusResponse | null> {
  try {
    const req: StatusRequest = { type: STATUS_REQUEST };
    const res = (await chrome.tabs.sendMessage(tabId, req, { frameId: 0 })) as StatusResponse | undefined;
    return res?.platform ? res : null;
  } catch {
    return null; // no content script in this tab, i.e. not NTU WebMail
  }
}

function setDot(level: Level | null, title: string): void {
  const dot = $('#dot');
  dot.style.background = level ? `var(--${level})` : 'var(--gray)';
  dot.title = title;
}

function renderNotWebmail(box: HTMLElement): void {
  const open = el('button', 'primary', '開啟 NTU WebMail');
  open.addEventListener('click', () => void chrome.tabs.create({ url: WEBMAIL_URL }));
  box.replaceChildren(
    el('p', '', '這個分頁不是 NTU WebMail。'),
    el('p', 'muted small', '在 WebMail 分頁中點這個圖示，就能看到收件匣的掃描狀態。'),
    open,
  );
  setDot(null, '不是 NTU WebMail');
}

function renderList(box: HTMLElement, s: ListStatus): void {
  const header = el('div', 'folder', el('b', '', s.mailboxLabel || '信件列表'), el('span', 'muted', `本頁未讀 ${s.total} 封`));

  if (!s.enabled) {
    box.replaceChildren(header, el('p', 'muted', '列表掃描已關閉。打開下方「自動掃描未讀信件」即可在列表上看到分數。'));
    setDot(null, '列表掃描已關閉');
    return;
  }

  if (s.unreadUnknown || s.total === 0) {
    const message = s.unreadUnknown ? '無法辨識未讀狀態' : '本頁沒有未讀信件。';
    box.replaceChildren(el('b', '', s.mailboxLabel), el('p', 'muted', message));
    setDot(null, message);
    return;
  }

  const grid = el(
    'div',
    'grid',
    ...(['danger', 'caution', 'safe'] as const).map((lv) =>
      el('div', `stat ${lv}`, el('span', 'n', String(s.levels[lv])), LEVEL_LABEL[lv]),
    ),
  );

  const parts: Node[] = [header, grid];
  const flagged = s.previews.filter(entry => entry.vt === 'flagged');
  if (flagged.length) parts.push(el('div', 'error', 'VirusTotal 偵測到威脅 · ' + flagged.length + ' 封'));

  const done = s.scanned + s.errors;
  if (s.pending > 0) {
    const bar = el('div', 'bar', el('span'));
    (bar.firstChild as HTMLElement).style.width = `${s.total ? Math.round((done / s.total) * 100) : 0}%`;
    parts.push(el('div', 'muted small', `掃描中… ${done} / ${s.total}`), bar);
  }

  const notes = [
    !settings.linkScan ? '連結掃描已關閉' : '',
    !settings.attachmentScan ? '附件掃描已關閉' : '',
    s.partial > 0 ? '內容不完整 ' + s.partial + ' 封' : '',
    s.errors > 0 ? `無法掃描 ${s.errors} 封` : '',
    s.unverified > 0 ? `未驗證寄件者 ${s.unverified} 封` : '',
  ].filter(Boolean);
  if (notes.length > 0) parts.push(el('div', 'muted small', notes.join(' · ')));
  if (s.withRemoteResources || s.withLinkPrivacy) {
    parts.push(el('div', 'privacy-summary small', el('b', '', '隱私'),
      [`外部資源 ${s.withRemoteResources} 封`, `疑似追蹤像素 ${s.withPossiblePixels} 封`,
        s.withLinkPrivacy ? `連結隱私 ${s.withLinkPrivacy} 封` : ''].filter(Boolean).join(' · ')));
  }

  if (s.top.length > 0) {
    parts.push(
      el('h2', '', '最需要注意的信'),
      el(
        'ul',
        'top',
        ...s.top.map((t) => {
          const subject = el('span', 'subject', t.subject || '（無主旨）');
          subject.title = t.subject;
          return el('li', '', el('span', `chip ${t.level}`, String(t.score)), subject);
        }),
      ),
    );
  }

  box.replaceChildren(...parts);
  const worst: Level | null = flagged.length || s.levels.danger ? 'danger' : s.levels.caution ? 'caution' : s.scanned && !s.partial && !s.errors ? 'safe' : null;
  setDot(worst, worst ? `這一頁最高等級：${LEVEL_LABEL[worst]}` : '尚未掃描');
}

const updatePreviews = bindPreviews();
let poll = 0;

async function refreshStatus(): Promise<void> {
  const box = $('#status');
  const id = ++poll;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const res = tab?.id === undefined ? null : await queryStatus(tab.id);
  if (id !== poll) return;
  updatePreviews(tab?.id, res?.list ?? null);
  if (!res) return renderNotWebmail(box);
  if (!res.list) {
    box.replaceChildren(el('p', 'muted', '目前頁面沒有信件列表（例如設定頁或完整檢視一封信）。'));
    setDot(null, '沒有信件列表');
    return;
  }
  renderList(box, res.list);
}

// ───────────────────────── Settings ─────────────────────────

const toggles: Record<LocalKey, HTMLInputElement> = {
  listScan: $('#opt-list'),
  openScan: $('#opt-open'),
  linkScan: $('#opt-links'),
  attachmentScan: $('#opt-attachments'),
};

let settings = DEFAULT_SETTINGS;
const updateReputation = bindReputation(applySettings);
const updateLlm = bindLlm(applySettings);

function applySettings(next: Settings) {
  const changed = !samePolicy(settings, next);
  settings = next;
  updateReputation(next);
  updateLlm(next);
  for (const key of Object.keys(toggles) as LocalKey[]) toggles[key].checked = next[key];
  if (changed || !next.listScan) updatePreviews(undefined, null);
  if (changed) refreshManual?.();
}

async function initSettings(): Promise<void> {
  let changed = false;
  onSettingsChanged(next => {
    changed = true;
    applySettings(next);
  });
  const initial = await loadSettings();
  if (!changed) applySettings(initial);
  for (const [key, input] of Object.entries(toggles) as Array<[LocalKey, HTMLInputElement]>) {
    input.addEventListener('change', async () => {
      await saveSettings({ [key]: input.checked });
      setTimeout(() => void refreshStatus(), 300); // give the tab a moment to apply it
    });
  }
  requestAnimationFrame(() => document.body.classList.add('ready'));
}

// ───────────────────────── Manual .eml check ─────────────────────────

const fileInput = $<HTMLInputElement>('#file');
const rawInput = $<HTMLTextAreaElement>('#raw');
const errorEl = $('#error');
const resultRoot = createPanelRoot($('#result'));
let refreshManual: (() => void) | undefined;
let generation = 0;
let stopReports: ReturnType<typeof startReports> | undefined;

function clearManual() {
  stopReports?.();
  generation++;
  refreshManual = undefined;
  resultRoot.querySelector('.panel')?.remove();
  errorEl.textContent = '';
}

rawInput.addEventListener('input', clearManual);

async function scan(raw: string | File): Promise<void> {
  clearManual();
  const current = generation;
  try {
    const bytes = typeof raw === 'string' ? raw : await raw.slice(0, MAX_MAIL_SOURCE_BYTES + 1).arrayBuffer();
    if (current !== generation) return;
    if (typeof bytes !== 'string') rawInput.value = new TextDecoder().decode(bytes);
    const [mail, { scanMail }] = await Promise.all([parseEml(bytes, DEFAULT_CONFIG, { verifyFiles: verifyAttachments(settings) }), import('../core/engine')]);
    if (current !== generation) return;
    const id = crypto.randomUUID();
    refreshManual = () => {
      stopReports?.();
      const analysis = scanMail(mail, settings);
      renderAnalysis(resultRoot, analysis);
      const panel = resultRoot.querySelector<HTMLElement>('.panel')!;
      const valid = () => current === generation && panel.isConnected;
      stopReports = startReports(mail, settings, 'manual', id, valid,
        items => showReports(panel, items, () => stopReports?.refresh()));
      showLlmScore(panel, mail, analysis, settings, id, valid, 'manual');
    };
    refreshManual();
  } catch (err) {
    if (current !== generation) return;
    errorEl.textContent = `無法解析這封信：${(err as Error).message}`;
  }
}

// File upload: analyze the raw bytes directly (keeps non-UTF-8 charsets such as Big5) and show the content in the textarea
fileInput.addEventListener('change', async () => {
  const file = fileInput.files?.[0];
  if (!file) return;
  await scan(file);
});

$('#scan').addEventListener('click', async () => {
  const raw = rawInput.value.trim();
  if (!raw) {
    errorEl.textContent = '請先上傳或貼上信件';
    return;
  }
  await scan(raw);
});

// ───────────────────────── Start ─────────────────────────

void initSettings();
void refreshStatus();
setInterval(() => void refreshStatus(), 1000); // the popup only lives while it is open
