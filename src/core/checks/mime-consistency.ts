import { BARE_URL, inspectHtml, type MailWithHtml } from '../parse/html';
import { MAX_HTML_EVIDENCE_LENGTH, MAX_HTML_ITEMS, MAX_HTML_URL_LENGTH } from '../parse/html-limits';
import type { Check, Link, Signal } from '../types';
import { classifyTarget } from '../util/target';
import { organization, shortenHost, type inspectLinks } from './links';

const FOOTER = /\b(?:unsubscribe|privacy policy|manage preferences|view in browser|terms of use)\b|取消訂閱|退訂|隱私權政策|管理訂閱|在瀏覽器中檢視/u;
const REQUEST = /\b(?:enter|provide|send|share|submit|confirm|reply with) (?:(?:us|me) )?(?:(?:your|the|a) )?(?:(?:account |current )?password|verification code|one[- ]time (?:password|code))\b|(?:輸入|提供|傳送|回覆|提交|填寫|告知) *(?:我們 *)?(?:您|你)?的? *(?:一次性|帳號)?(?:密碼|驗證碼)/gu;
const NEGATIVE = /(?:\b(?:never|not|don['’]t|won['’]t|cannot|avoid|no need to)\b|勿|不要|不可|不會|無須|無需|不必|禁止|不得)[^。.!?！？;；]{0,48}$/u;
const MAX_LABEL = 128;

function normalize(text: string) {
  return text.normalize('NFKC').toLowerCase().replace(/\p{Cf}/gu, '').replace(/\s+/gu, ' ').trim();
}

function requestsSecret(text: string) {
  const visible = normalize(text);
  for (const match of visible.matchAll(REQUEST)) {
    if (!NEGATIVE.test(visible.slice(Math.max(0, match.index - 64), match.index))) return true;
  }
  return false;
}

interface Destination {
  host: string;
  org: string;
  label: string;
}

function add(items: Destination[], host: string, text: string) {
  if (!host) return;
  const label = normalize(text.slice(0, MAX_LABEL + 1)).replace(/[:\s]+$/u, '');
  if (!FOOTER.test(label)) items.push({ host, org: organization(host), label });
}

function plainDestinations(plain: string) {
  const items: Destination[] = [];
  let count = 0;
  let start = 0;
  for (const match of plain.matchAll(BARE_URL)) {
    const url = match[0];
    if (++count > MAX_HTML_ITEMS || url.length > MAX_HTML_URL_LENGTH) return;
    const before = plain.slice(Math.max(start, match.index - MAX_LABEL - 1), match.index);
    const caption = before.slice(Math.max(before.lastIndexOf('\n'), before.lastIndexOf('\r')) + 1);
    add(items, classifyTarget(url.replace(/[),.;]+$/, '')).host, caption);
    start = match.index + url.length;
  }
  return items;
}

function uniqueLabels(items: Destination[]) {
  const labels = new Map<string, Destination | null>();
  for (const item of items) {
    if (!item.label || item.label.length > MAX_LABEL) continue;
    labels.set(item.label, labels.has(item.label) ? null : item);
  }
  return labels;
}

function conflict(plain: Destination[], anchors: Link[]) {
  const html: Destination[] = [];
  for (const { host, text } of anchors) add(html, host, text);
  if (!plain.length || !html.length) return;
  const left = plain[0]!;
  const right = html[0]!;
  if (left.org !== right.org && plain.every(d => d.org === left.org) && html.every(d => d.org === right.org)) {
    return { left, right };
  }
  const targets = uniqueLabels(html);
  for (const [label, source] of uniqueLabels(plain)) {
    const target = targets.get(label);
    if (source && target && source.org !== target.org) return { left: source, right: target };
  }
}

export function inspectMimeConsistency(
  mail: MailWithHtml, linkScan: boolean, displayMismatch?: ReturnType<typeof inspectLinks>['displayMismatch'],
) {
  const pair = mail.alternatives;
  const signals: Signal[] = [];
  if (mail.source !== 'eml' || !pair) return { signals, unavailable: false };
  if (mail.sourceCapped || pair === 'unavailable') return { signals, unavailable: true };
  const html = pair.html === mail.html && mail.htmlInfo ? mail.htmlInfo : inspectHtml(pair.html);
  if (html.limited) return { signals, unavailable: true };

  const plainRequest = requestsSecret(pair.plain);
  if (plainRequest !== requestsSecret(html.text)) {
    signals.push({
      id: 'content.mime-request', category: 'content', points: 0,
      title: '只有' + (plainRequest ? '純文字' : ' HTML ') + '版本要求提供密碼或驗證碼',
    });
  }

  if (linkScan) {
    const plain = plainDestinations(pair.plain);
    if (!plain) return { signals, unavailable: true };
    const changed = conflict(plain, html.anchors.filter(link => !html.footerAnchors?.has(link)));
    if (changed) {
      const { left, right } = changed;
      const duplicate = displayMismatch?.shown === left.host && displayMismatch.actual === right.host;
      const limit = Math.floor((MAX_HTML_EVIDENCE_LENGTH - '純文字 ，HTML '.length) / 2);
      signals.push({
        id: 'content.mime-destination', category: 'content', points: duplicate ? 0 : 3,
        title: '純文字與 HTML 版本的連結目的地不同',
        evidence: '純文字 ' + shortenHost(left.host, limit) + '，HTML ' + shortenHost(right.host, limit),
      });
    }
  }
  return { signals, unavailable: false };
}

export const checkMimeConsistency: Check = mail => inspectMimeConsistency(mail, true).signals;
