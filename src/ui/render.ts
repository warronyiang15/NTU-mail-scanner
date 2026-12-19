import type { Level, Verdict } from '../core/types';

/**
 * Result panel.
 * Security rule: mail content (evidence etc.) may only be put on the page via textContent,
 * never innerHTML. Otherwise an attacker could plant HTML/JS in a mail and turn our panel
 * into an XSS entry point.
 */

export const LEVEL_TEXT: Record<Level, string> = {
  safe: '看起來安全',
  caution: '請注意',
  danger: '危險',
};

const STYLE = `
  :host { all: initial; }
  .panel { font: 14px/1.5 system-ui, "Noto Sans TC", sans-serif; border-radius: 8px;
           padding: 10px 14px; margin: 8px 0; border: 1px solid; color: #1f2328; }
  .safe    { background: #eef8f0; border-color: #4a9a5b; }
  .caution { background: #fff7e6; border-color: #c98a00; }
  .danger  { background: #fdecec; border-color: #c62828; }
  .head { display: flex; gap: 8px; align-items: baseline; font-weight: 600; }
  .score { font-size: 18px; }
  .warn { margin: 6px 0 0; color: #8a5a00; }
  ul { margin: 6px 0 0; padding-left: 18px; }
  .pts { font-variant-numeric: tabular-nums; color: #57606a; margin-left: 4px; }
  .ev { display: block; color: #57606a; font-size: 12px; word-break: break-all; }
`;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

/** Create a Shadow DOM container so page CSS does not affect the panel (and vice versa). */
export function createPanelRoot(host: HTMLElement): ShadowRoot {
  const root = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = STYLE;
  root.append(style);
  return root;
}

/** Render the verdict into root (replacing any previous panel). */
export function renderVerdict(root: ShadowRoot | HTMLElement, verdict: Verdict, partial = false): void {
  root.querySelector('.panel')?.remove();

  const incomplete = partial && verdict.level === 'safe';
  const panel = el('div', `panel ${incomplete ? 'partial' : verdict.level}`);
  const head = el('div', 'head');
  head.append(el('span', 'score', `${verdict.score}/10`), el('span', '', incomplete ? '部分結果' : LEVEL_TEXT[verdict.level]));
  panel.append(head);

  if (partial) panel.append(el('p', 'warn', '⚠ 掃描不完整，部分內容或規則未檢查。'));
  if (!verdict.authChecked) {
    panel.append(el('p', 'warn', '⚠ 未驗證寄件者：拿不到收信伺服器的 SPF/DKIM/DMARC 結果'));
  }

  if (verdict.signals.length > 0) {
    const ul = el('ul');
    for (const s of verdict.signals) {
      const li = el('li', '', s.title);
      li.append(el('span', 'pts', s.points > 0 ? `+${s.points}` : `${s.points}`));
      if (s.evidence) li.append(el('span', 'ev', s.evidence));
      ul.append(li);
    }
    panel.append(ul);
  }

  root.append(panel);
}
