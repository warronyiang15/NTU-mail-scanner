import { isLinkPrivacy, PIXEL_ID } from '../core/checks/privacy';
import type { Verdict } from '../core/types';
import type { Analysis } from '../core/engine';
import { MIME_UNAVAILABLE } from '../core/preview';
import { describeVerdict, disabledText } from './render';

/** State of the small score badge shown next to a mail in the message list. */
export type BadgeState =
  | { kind: 'pending' }
  | { kind: 'done'; verdict: Verdict; partial: boolean; disabled?: Analysis['disabled']; containerNotices?: string[]; mimeUnavailable?: boolean; vt?: 'ask' | 'flagged' | 'pending' | 'skipped' | 'hourly-limit' }
  | { kind: 'error'; reason: string };

const STYLE = `
  :host { all: initial; display: inline-block; vertical-align: middle; margin-right: 6px; }
  .b { display: inline-block; min-width: 18px; padding: 0 5px; border-radius: 8px; text-align: center;
       font: 600 11px/16px system-ui, "Noto Sans TC", sans-serif; color: #fff; }
  .safe { background: #2e7d32; } .caution { background: #b26a00; } .danger { background: #c62828; }
  .pending, .error { background: #8c959f; }
`;

/** Create an empty badge. Its content lives in a Shadow DOM so the page CSS cannot change it. */
export function createBadge(): HTMLElement {
  const host = document.createElement('span');
  const root = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = STYLE;
  const b = document.createElement('span');
  b.className = 'b pending';
  root.append(style, b);
  return host;
}

/** Update a badge. Text goes in via textContent / title only (never innerHTML). */
export function setBadge(host: HTMLElement, state: BadgeState): void {
  const b = host.shadowRoot?.querySelector<HTMLElement>('.b');
  if (!b) return;
  host.dataset.state = state.kind;

  if (state.kind === 'pending') {
    b.className = 'b pending';
    b.textContent = '…';
    host.title = 'NTU Mail Scanner：掃描中';
    return;
  }
  if (state.kind === 'error') {
    b.className = 'b error';
    b.textContent = '?';
    host.title = `NTU Mail Scanner：${state.reason}`;
    return;
  }

  const v = state.verdict;
  const limited = state.partial || !!state.disabled?.length;
  const { privacy, reasons, incomplete, label, authWarning } = describeVerdict(v, limited, !!state.containerNotices?.length);
  b.className = 'b ' + (incomplete ? 'pending' : v.level);
  const highlight = privacy.some(s => s.id === PIXEL_ID || isLinkPrivacy(s));
  b.textContent = String(v.score) + (limited ? '*' : '') + (highlight ? ' · 隱私' : '');
  if (state.vt === 'flagged') {
    b.className = 'b danger';
    b.textContent += ' · VT ⚠';
  } else if (state.vt) b.textContent += state.vt === 'ask' ? ' · VT 待確認' : state.vt === 'pending' ? ' · VT…'
    : state.vt === 'hourly-limit' ? ' · VT 達上限' : ' · VT?';
  host.title = [
    `NTU Mail Scanner：${v.score}/10 ${state.vt === 'flagged' ? 'VirusTotal 偵測到威脅' : label}`,
    ...(state.vt === 'ask' ? ['請在純文字預覽中確認要查詢的網域'] : state.vt === 'pending' ? ['VirusTotal 查詢中'] : state.vt === 'skipped' ? ['VirusTotal 部分項目未完成'] : []),
    ...(state.vt === 'hourly-limit' ? ['VirusTotal 已達每小時查詢上限'] : []),
    ...(authWarning ? [authWarning] : []),
    ...(state.disabled?.length ? [disabledText(state.disabled)] : []),
    ...(state.containerNotices ?? []),
    ...(state.mimeUnavailable ? [MIME_UNAVAILABLE] : []),
    ...reasons.slice(0, 3).map((s) => `• ${s.title}`),
    ...(privacy.length ? ['隱私 · ' + privacy.map(s => s.title).join(' · ')] : []),
    ...(privacy.some(s => s.category === 'content') ? ['無法確認資源是否已載入。'] : []),
    ...(state.partial ? ['* 內容不完整，部分連結或附件可能尚未檢查'] : []),
  ].join('\n');
}
