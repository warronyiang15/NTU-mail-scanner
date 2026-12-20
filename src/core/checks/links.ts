import { parse } from 'tldts';
import { inspectHtml, type MailWithHtml } from '../parse/html';
import { MAX_HTML_EVIDENCE_LENGTH, MAX_HTML_ITEMS, MAX_HTML_URL_LENGTH, hasLinkAnalysisLimit } from '../parse/html-limits';
import type { Check, CheckContext, Config, Signal } from '../types';
import { getAttachmentExtension } from '../util/attachment-catalog';
import { displayedHost, inspectDomain, type DomainWarning } from '../util/confusables';
import { parseAttachmentFilename } from '../util/filename';
import { inDomainList, ntuLookalike } from '../util/ntu';
import { classifyTarget, isScriptSchemeTarget, normalizeTargetHost, type TargetDecision } from '../util/target';
import { SHORTENER_DOMAINS } from '../util/url-privacy';

const KNOWN_TRACKERS = ['sng.link'];
const REDIRECT_PARAMETERS = new Set([
  'url', 'u', 'redirect', 'redirect_uri', 'redirect_url', 'redirecturl', 'next', 'target', 'dest',
  'destination', 'return', 'return_to', 'returnurl', 'continue',
]);
const CONFIRM_FINDINGS = new Set([
  'link.confusable-domain', 'link.confusable-label', 'link.display-mismatch', 'link.ntu-lookalike',
  'link.ip-host', 'link.shortener', 'link.risky-download', 'link.embedded-credentials',
  'link.nonstandard-port', 'link.possible-redirect', 'link.insecure-http', 'link.external-app',
]);

export function organization(host: string) {
  return parse(host, { allowPrivateDomains: true, extractHostname: false }).domain ?? host;
}

export { hasLinkAnalysisLimit } from '../parse/html-limits';

export function isBlockedLinkHost(host: string, config: Pick<Config, 'userBlockDomains'>): boolean {
  return inDomainList(normalizeTargetHost(host), config.userBlockDomains.map(normalizeTargetHost));
}

export function shortenHost(host: string, limit = MAX_HTML_EVIDENCE_LENGTH): string {
  return host.length <= limit ? host : '…' + host.slice(1 - limit);
}

function finding(id: string, points: number, title: string, evidence?: string): Signal {
  return {
    id: 'link.' + id,
    category: 'link',
    points,
    title,
    ...(evidence ? { evidence } : {}),
  };
}

function checkWebLink(
  shownMismatch: string, host: string, targetOrg: string, fromOrg: string,
  config: Config, warning: DomainWarning | null, blocked: boolean,
): Signal[] {
  const signals: Signal[] = [];
  const evidence = shortenHost(host);
  if (warning?.reference) {
    signals.push(finding('confusable-domain', 5, '連結網域與另一個網域外觀相似', evidence));
  } else if (warning) {
    signals.push(finding('confusable-label', 0, '連結網域含有易混淆的字元', evidence));
  }
  if (shownMismatch) {
    const hostLimit = Math.floor((MAX_HTML_EVIDENCE_LENGTH - '顯示 ，實際前往 '.length) / 2);
    signals.push(finding('display-mismatch', 3, '連結顯示的網域與實際目的地不同',
      `顯示 ${shortenHost(shownMismatch, hostLimit)}，實際前往 ${shortenHost(host, hostLimit)}`));
  }

  const lookalike = warning?.reference ? null : ntuLookalike(host);
  if (lookalike?.kind === 'keyword') {
    signals.push(finding('ntu-keyword', 2, '連結網域含有「ntu」，但並非臺大網域', evidence));
  } else if (lookalike) {
    signals.push(finding('ntu-lookalike', 5, '連結網域與臺大網域相似', evidence));
  }

  if (parse(host, { extractHostname: false }).isIp) {
    signals.push(finding('ip-host', 2, '連結直接使用 IP 位址', evidence));
  }
  const allowed = !blocked && inDomainList(host, config.userAllowDomains.map(normalizeTargetHost));
  if (blocked) signals.push(finding('user-blocked', 5, '連結網域在你的封鎖清單裡', evidence));
  if (!allowed && inDomainList(host, SHORTENER_DOMAINS)) {
    signals.push(finding('shortener', 1, '縮網址可能轉址，最終目的地尚未確認', evidence));
  }
  if (!allowed && signals.some(s => s.points > 0) && fromOrg && fromOrg !== targetOrg && !inDomainList(host, KNOWN_TRACKERS)) {
    signals.push(finding('sender-mismatch', 1, '可疑連結的網域與寄件者網域不同', evidence));
  }
  return signals;
}

function protocolFinding(target: TargetDecision): Signal | null {
  switch (target.reason) {
    case 'insecure-http': return finding('insecure-http', 0, '連結使用未加密的 HTTP', shortenHost(target.host));
    case 'external-app': return finding('external-app', 0, '連結會要求開啟外部應用程式', target.scheme);
    case 'mailto': return finding('mailto', 0, '連結會開啟撰寫郵件功能', 'mailto');
    case 'tel': return finding('tel', 0, '連結會開啟通話功能', 'tel');
    default:
      if (target.action === 'block') return finding('unsafe-scheme', 3, '連結使用不安全的通訊協定', target.scheme);
      if (target.action === 'invalid') return finding('unrecognized-target', 0, '無法確認連結目的地');
      return null;
  }
}

function decodedFilename(pathname: string): string {
  const name = pathname.slice(pathname.lastIndexOf('/') + 1);
  try {
    return decodeURIComponent(name);
  } catch {
    return name;
  }
}

export function riskyFilename(name: string): boolean {
  if (!name || name.length > MAX_HTML_URL_LENGTH) return false;
  const entry = getAttachmentExtension(parseAttachmentFilename(name).suffix);
  return !!entry?.points;
}

function possibleRedirectHost(url: URL, targetOrg: string): string {
  for (const [name, value] of url.searchParams) {
    if (!REDIRECT_PARAMETERS.has(name.toLowerCase())) continue;
    const { host } = classifyTarget(value);
    if (host && organization(host) !== targetOrg && inspectDomain(host) !== 'invalid') return host;
  }
  return '';
}

interface LinkEvidence {
  fromOrg?: string;
  sourceHost?: string;
  sourceDownload?: boolean;
  downloadName?: string;
}

export function evaluateLink(target: TargetDecision, label: string, { config }: CheckContext, evidence: LinkEvidence = {}) {
  const protocol = protocolFinding(target);
  const signals: Signal[] = [];
  const { host } = target;
  let domainWarning: DomainWarning | null = null;
  let action: TargetDecision['action'] = target.action;
  let shownMismatch = '';
  let redirectHost = '';
  let invalidDomain = false;

  if (host && target.destination) {
    const targetOrg = organization(host);
    const shown = displayedHost(label);
    const source = evidence.sourceHost || '';
    shownMismatch = [shown, source].find(candidate => candidate && organization(candidate) !== targetOrg) ?? '';
    const warning = inspectDomain(host, shown || source);
    const blocked = isBlockedLinkHost(host, config);
    if (warning === 'invalid') {
      invalidDomain = true;
      action = blocked ? 'block' : 'invalid';
      if (blocked) signals.push(finding('user-blocked', 5, '連結網域在你的封鎖清單裡', shortenHost(host)));
      signals.push(finding('unrecognized-target', 0, '無法確認連結目的地'));
    } else {
      domainWarning = warning;
      signals.push(...checkWebLink(shownMismatch, host, targetOrg, evidence.fromOrg ?? '', config, warning, blocked));
      const url = new URL(target.destination);
      const safeHost = shortenHost(host);
      if (evidence.sourceDownload || riskyFilename(decodedFilename(url.pathname)) || riskyFilename(evidence.downloadName ?? '')) {
        signals.push(finding('risky-download', 0, '連結可能下載含有主動內容的檔案', safeHost));
      }
      if (url.username || url.password) {
        signals.push(finding('embedded-credentials', 0, '網址內嵌登入資訊', safeHost));
      }
      if (url.port) signals.push(finding('nonstandard-port', 0, '連結使用非預設連接埠', safeHost));
      redirectHost = possibleRedirectHost(url, targetOrg);
      if (redirectHost) signals.push(finding('possible-redirect', 0, '連結可能轉址至其他網域', shortenHost(redirectHost)));
      if (blocked) action = 'block';
    }
  }
  if (protocol) signals.push(protocol);
  const confirmation = signals.filter(signal => CONFIRM_FINDINGS.has(signal.id));
  if (action === 'pass' && confirmation.length) action = 'confirm';
  return {
    action, signals, confirmation, domainWarning, invalidDomain, redirectHost,
    displayMismatch: shownMismatch && !invalidDomain ? { shown: shownMismatch, actual: host } : undefined,
  };
}

export function inspectLinks(mail: MailWithHtml, { config }: CheckContext) {
  const domains = new Map<string, DomainWarning>();
  let limited = hasLinkAnalysisLimit(mail.links);
  const findings = new Map<string, Signal>();
  const add = (signal: Signal) => {
    if (!findings.has(signal.id)) findings.set(signal.id, signal);
  };
  const fromOrg = organization(normalizeTargetHost(mail.from?.domain ?? ''));
  let scriptAnchors: Set<string> | undefined;
  let displayMismatch: { shown: string; actual: string } | undefined;

  for (const link of mail.links.slice(0, MAX_HTML_ITEMS)) {
    const { href, text } = link;
    const downloadName = 'downloadName' in link && typeof link.downloadName === 'string' ? link.downloadName : undefined;
    const target = classifyTarget(href);
    if (mail.html && target.reason !== 'too-long' && isScriptSchemeTarget(href)) {
      scriptAnchors ??= new Set((mail.htmlInfo ?? inspectHtml(mail.html)).anchors
        .filter(link => isScriptSchemeTarget(link.href)).map(link => link.href));
      if (scriptAnchors.has(href)) continue;
    }
    const result = evaluateLink(target, text, { config }, { fromOrg, downloadName });
    const warning = result.domainWarning;
    if (warning && (!domains.has(target.host) || warning.reference)) domains.set(target.host, warning);
    displayMismatch ??= result.displayMismatch;
    limited ||= result.invalidDomain;
    for (const signal of result.signals) add(signal);
  }
  return { signals: [...findings.values()], domains: [...domains.values()], limited, displayMismatch };
}

export const checkLinks: Check = (mail, ctx) => inspectLinks(mail, ctx).signals;
