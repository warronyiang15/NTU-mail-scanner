import { isHtmlWarning } from '../core/checks/active-html';
import { isMissingAuthWarning } from '../core/checks/auth';
import { isPrivacySignal } from '../core/checks/privacy';
import type { Analysis } from '../core/engine';
import type { ArchiveEntry } from '../core/checks/attachments';
import { MAX_HTML_EVIDENCE_LENGTH, MAX_HTML_ITEMS } from '../core/parse/html-limits';
import { attachmentNotes, MIME_UNAVAILABLE } from '../core/preview';
import type { Level, Link, Signal, Verdict } from '../core/types';
import { classifyTarget } from '../core/util/target';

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

export function disabledText(disabled: Analysis['disabled']) {
  return disabled.map(category => category === 'link' ? '連結' : '附件').join('、') + '掃描已關閉';
}

export function describeVerdict(verdict: Verdict, partial: boolean, embeddedContentUninspected = false) {
  const privacy: Signal[] = [];
  const reasons: Signal[] = [];
  for (const signal of verdict.signals) {
    if (isMissingAuthWarning(signal)) continue;
    (isPrivacySignal(signal) ? privacy : reasons).push(signal);
  }
  const authDetail = verdict.signals.find(isMissingAuthWarning)?.title ?? '拿不到收信伺服器的 SPF/DKIM/DMARC 結果';
  const authWarning = verdict.authChecked ? null : `⚠ 未驗證寄件者：${authDetail}`;
  const incomplete = partial && verdict.level === 'safe';
  let label = LEVEL_TEXT[verdict.level];
  if (incomplete) label = '部分結果';
  else if (verdict.level === 'safe' && (embeddedContentUninspected || privacy.length ||
    reasons.some(s => s.category === 'link' || s.category === 'attachment' || s.id.startsWith('content.mime-')))) label = '風險分數低';
  return { privacy, reasons, incomplete, label, authWarning };
}

const STYLE = `
  :host { all: initial; }
  .panel { font: 14px/1.5 system-ui, "Noto Sans TC", sans-serif; border-radius: 8px;
           padding: 10px 14px; margin: 8px 0; border: 1px solid; color: #1f2328; }
  .safe    { background: #eef8f0; border-color: #4a9a5b; }
  .caution { background: #fff7e6; border-color: #c98a00; }
  .danger  { background: #fdecec; border-color: #c62828; }
  .partial { background: #f4f6f8; border-color: #8c959f; }
  .head { display: flex; gap: 8px; align-items: baseline; font-weight: 600; }
  .score { font-size: 18px; }
  .warn { margin: 6px 0 0; color: #8a5a00; }
  .html-warning { margin: 8px 0; padding: 8px 10px; border: 1px solid #c62828; border-inline-start-width: 4px;
                  border-radius: 6px; background: #fff0f0; color: #781414; }
  .html-warning p { margin: 4px 0 0; }
  .html-warning code { display: block; margin-top: 2px; overflow-wrap: anywhere; }
  ul { margin: 6px 0 0; padding-left: 18px; }
  .pts { font-variant-numeric: tabular-nums; color: #57606a; margin-left: 4px; }
  .ev { display: block; color: #57606a; font-size: 12px; word-break: break-all; }
  .privacy { margin-top: 10px; padding-top: 8px; border-top: 1px solid #0002; overflow-wrap: anywhere; }
  .privacy small { display: block; color: #57606a; margin-top: 4px; }
  .llm { margin-top: 10px; padding: 8px; border: 1px solid #8daaca; border-radius: 6px;
         background: #f1f5fb; color: #243b53; overflow-wrap: anywhere; }
  .llm small { display: block; margin-top: 4px; }
  .cleanup { margin-top: 8px; overflow-wrap: anywhere; }
  .cleanup summary { cursor: pointer; font-weight: 600; }
  .cleanup ul { max-height: 180px; overflow-y: auto; }
  .cleanup li { margin: 6px 0; }
  .cleanup button { margin-left: 8px; background: white; color: #0b5cad; border: 1px solid #8daaca;
    border-radius: 5px; padding: 3px 8px; cursor: pointer; font: inherit; }
  .domains { overflow-wrap: anywhere; max-height: 180px; overflow-y: auto; }
  .link-destinations { margin-top: 10px; padding-top: 8px; border-top: 1px solid #0002; }
  .link-destinations summary { cursor: pointer; font-weight: 600; }
  .link-destinations ol { max-height: 180px; overflow: auto; margin: 6px 0 0; padding-inline-start: 24px; }
  .link-destinations li + li { margin-top: 6px; }
  .link-destinations li { overflow-wrap: anywhere; }
  .link-destinations code, .link-destinations small { display: block; }
  .files { margin-top: 10px; border-top: 1px solid #0002; padding-top: 8px; overflow-wrap: anywhere; }
  .files summary { cursor: pointer; font-weight: 600; }
  .files li { margin: 5px 0; }
  .files small { display: block; color: #784500; }
  .members { border-left: 2px solid #c98a00; padding-left: 22px; max-height: 240px; overflow: auto; }
  .file-suffix { display: block; color: #57606a; font-size: 12px; }
`;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

export function htmlWarningBanner({ title, points, evidence }: Pick<Signal, 'title' | 'points' | 'evidence'>): HTMLElement {
  const banner = el('div', 'html-warning');
  banner.setAttribute('role', 'alert');
  const detail = el('p', '', title);
  detail.append(el('span', 'pts', `+${points}`));
  banner.append(el('strong', '', '危險 · 請勿直接開啟原始郵件'), detail);
  if (evidence) {
    const source = el('p', '', '觸發警告的原始 HTML 標記（只列名稱）');
    source.append(el('code', '', evidence));
    banner.append(source, el('p', '', '純文字預覽只顯示從郵件擷取出的內文。'));
  }
  return banner;
}

/** Create a Shadow DOM container so page CSS does not affect the panel (and vice versa). */
export function createPanelRoot(host: HTMLElement): ShadowRoot {
  const root = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = STYLE;
  root.append(style);
  return root;
}

export function privacySection(findings: (Pick<Signal, 'title' | 'evidence'> & { category?: Signal['category'] })[]): HTMLElement {
  const section = el('section', 'privacy');
  section.append(el('strong', '', '隱私'));
  for (const { title, evidence } of findings) {
    const row = el('div', '', title);
    if (evidence) row.append(' · ', el('bdi', '', evidence));
    section.append(row);
  }
  if (findings.some(s => s.category === 'link')) {
    section.append(el('small', '', '開啟連結時，網站可能記錄點擊或識別收件者。此提示不影響風險分數。'));
  }
  if (findings.some(s => s.category !== 'link')) {
    section.append(el('small', '', '僅依信件原始碼判斷，無法確認資源是否已載入。'));
  }
  return section;
}

function attachmentSuffix(suffix: string): HTMLElement {
  const label = el('span', 'file-suffix', '偵測到的副檔名 ');
  const value = el('bdi', '', suffix);
  value.dir = 'ltr';
  label.append(value);
  return label;
}

export function attachmentList(names: string[], notes: string[][], suffixes: string[], archives?: ArchiveEntry[][]) {
  const list = el('ul');
  names.forEach((name, i) => {
    const row = el('li');
    row.append(el('bdi', '', name));
    const suffix = suffixes[i];
    if (suffix) row.append(attachmentSuffix(suffix));
    for (const note of notes[i] ?? []) row.append(el('small', '', note));
    const members = archives?.[i];
    if (members?.length) {
      const details = el('ul', 'members');
      details.setAttribute('aria-label', '壓縮檔內的檔案');
      for (const member of members) {
        const entry = el('li');
        entry.append(el('bdi', '', member.name));
        if (member.suffix) entry.append(attachmentSuffix(member.suffix));
        for (const reason of member.reasons) entry.append(el('small', '', reason));
        details.append(entry);
      }
      row.append(el('small', '', 'ZIP 內的檔案'), details);
    }
    list.append(row);
  });
  return list;
}

export function domainList(domains: Analysis['domains']) {
  const list = el('ul', 'domains');
  for (const { host, reference } of domains) {
    const row = el('li');
    row.append('實際目的地　', el('bdi', '', host));
    if (reference) row.append(el('br'), '外觀相似的網域　', el('bdi', '', reference));
    list.append(row);
  }
  return list;
}

function linkDestinationList(links: readonly Link[]) {
  const details = el('details', 'link-destinations');
  details.open = true;
  const items = links.slice(0, MAX_HTML_ITEMS);
  details.append(el('summary', '', `連結目的地（${items.length}）`));
  const list = el('ol');
  for (const { href, text } of items) {
    const target = classifyTarget(href);
    const row = el('li');
    const label = text.trim().replace(/\p{Bidi_Control}/gu, '').replace(/\s+/g, ' ');
    if (label && label !== href.trim()) {
      const short = label.slice(0, MAX_HTML_EVIDENCE_LENGTH).replace(/[\ud800-\udbff]$/, '');
      row.append(el('bdi', '', short + (short.length < label.length ? '…' : '')));
    }
    if (target.action === 'block' || target.action === 'invalid') {
      const message = target.action === 'block' ? `不安全的通訊協定（${target.scheme}:）` : '無法確認連結目的地';
      row.append(el('small', '', message));
    } else {
      const url = target.destination ? new URL(target.destination) : null;
      const credentials = !!(url?.username || url?.password);
      if (url && credentials) url.username = url.password = '';
      const destination = el('code');
      const value = el('bdi', '', url?.href ?? href.trim());
      value.dir = 'ltr';
      destination.append(value);
      row.append(destination);
      if (credentials) row.append(el('small', '', '已隱藏網址內嵌的登入資訊'));
    }
    list.append(row);
  }
  details.append(list);
  if (links.length > items.length) details.append(el('small', '', '已達連結顯示上限，其餘連結未列出。'));
  return details;
}

export function renderAnalysis(root: ShadowRoot | HTMLElement, result: Analysis, links: readonly Link[] = []) {
  const embedded = result.attachments.some(item => item.embeddedContentUninspected);
  const panel = renderVerdict(root, result.verdict, result.coverage.length > 0, result.disabled, embedded);
  if (result.coverage.includes('mime-unavailable')) panel.append(el('p', 'warn', MIME_UNAVAILABLE));
  if (result.domains.length) panel.append(domainList(result.domains));
  if (links.length && !result.disabled.includes('link')) panel.append(linkDestinationList(links));
  if (result.attachments.length) {
    const files = el('details', 'files');
    const notes = result.attachments.map(attachmentNotes);
    files.open = notes.some(rows => rows.length > 0);
    files.append(el('summary', '', `附件明細（${notes.length}）`),
      attachmentList(result.attachments.map(item => item.name), notes, result.attachments.map(item => item.suffix),
        result.attachments.map(item => item.archive?.entries ?? [])));
    panel.append(files);
  }
}

/** Render the verdict into root (replacing any previous panel). */
export function renderVerdict(
  root: ShadowRoot | HTMLElement, verdict: Verdict, partial = false,
  disabled: Analysis['disabled'] = [], embeddedContentUninspected = false,
) {
  root.querySelector('.panel')?.remove();

  const { privacy, reasons, incomplete, label, authWarning } = describeVerdict(verdict, partial || disabled.length > 0, embeddedContentUninspected);
  const htmlWarning = reasons.find(isHtmlWarning);
  const otherReasons = reasons.filter(signal => signal !== htmlWarning);
  const panel = el('div', `panel ${incomplete ? 'partial' : verdict.level}`);
  const head = el('div', 'head');
  head.append(el('span', 'score', `${verdict.score}/10`), el('span', '', label));
  panel.append(head);
  if (htmlWarning) panel.append(htmlWarningBanner(htmlWarning));

  if (partial) panel.append(el('p', 'warn', '⚠ 掃描不完整，部分內容或規則未檢查。'));
  if (disabled.length) panel.append(el('p', 'warn', disabledText(disabled)));
  if (authWarning) panel.append(el('p', 'warn', authWarning));

  if (otherReasons.length > 0) {
    const ul = el('ul');
    for (const s of otherReasons) {
      const li = el('li', '', s.title);
      li.append(el('span', 'pts', s.points > 0 ? `+${s.points}` : `${s.points}`));
      if (s.evidence && s.category === 'attachment') {
        const evidence = el('span', 'ev');
        evidence.append(el('bdi', '', s.evidence));
        if ('attachmentSuffix' in s && typeof s.attachmentSuffix === 'string') {
          evidence.append(attachmentSuffix(s.attachmentSuffix));
        }
        li.append(evidence);
      } else if (s.evidence) {
        li.append(el('span', 'ev', s.evidence));
      }
      ul.append(li);
    }
    panel.append(ul);
  }
  if (privacy.length) panel.append(privacySection(privacy));

  root.append(panel);
  return panel;
}
