import { parse } from 'tldts';
import { inspectHtml, type MailWithHtml } from '../parse/html';
import { MAX_HTML_EVIDENCE_LENGTH, MAX_HTML_ITEMS, MAX_HTML_URL_LENGTH } from '../parse/html-limits';
import type { Check, Config, Link, Signal } from '../types';
import { registrableDomain } from '../util/domain';
import { inDomainList, ntuLookalike } from '../util/ntu';
import { classifyTarget, isScriptSchemeTarget, normalizeTargetHost } from '../util/target';

/**
 * Links. Owner: @wzwr
 *
 * Available data: mail.links (each link has href, visible text, and host)
 * Helpers: registrableDomain() and isSubdomainOf() in src/core/util/domain.ts
 * No network lookups (e.g. Safe Browsing), see docs/SPEC.md Q6
 */

const SHORTENERS = ['bit.ly', 'tinyurl.com'];
const KNOWN_TRACKERS = ['sng.link'];
const DOMAIN_LABEL = /^[\p{L}\p{M}\p{N}-]+(?:\.[\p{L}\p{M}\p{N}-]+)+\.?$/u;

export function hasLinkAnalysisLimit(links: readonly Link[]): boolean {
  return links.length > MAX_HTML_ITEMS || links.some(link => link.href.length > MAX_HTML_URL_LENGTH);
}

export function isBlockedLinkHost(host: string, config: Pick<Config, 'userBlockDomains'>): boolean {
  return inDomainList(normalizeTargetHost(host), config.userBlockDomains.map(normalizeTargetHost));
}

function displayedHost(label: string): string {
  if (label.length > MAX_HTML_URL_LENGTH) return '';
  const text = label.trim();
  if (/^(?:https?:)?\/\//i.test(text)) return classifyTarget(text).host;
  return DOMAIN_LABEL.test(text) ? classifyTarget('https://' + text).host : '';
}

function shortenHost(host: string, limit = MAX_HTML_EVIDENCE_LENGTH): string {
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

function checkWebLink(text: string, host: string, fromOrg: string, config: Config): Signal[] {
  const signals: Signal[] = [];
  const targetOrg = registrableDomain(host);
  const evidence = shortenHost(host);
  const shownHost = displayedHost(text);
  if (shownHost && registrableDomain(shownHost) !== targetOrg) {
    const hostLimit = Math.floor((MAX_HTML_EVIDENCE_LENGTH - '顯示 ，實際前往 '.length) / 2);
    signals.push(finding('display-mismatch', 3, '連結顯示的網域與實際目的地不同',
      `顯示 ${shortenHost(shownHost, hostLimit)}，實際前往 ${shortenHost(host, hostLimit)}`));
  }

  const lookalike = ntuLookalike(host);
  if (lookalike?.kind === 'keyword') {
    signals.push(finding('ntu-keyword', 2, '連結網域含有「ntu」，但並非臺大網域', evidence));
  } else if (lookalike) {
    signals.push(finding('ntu-lookalike', 5, '連結網域與臺大網域相似', evidence));
  }

  if (parse(host, { extractHostname: false }).isIp) {
    signals.push(finding('ip-host', 2, '連結直接使用 IP 位址', evidence));
  }
  const blocked = isBlockedLinkHost(host, config);
  const allowed = !blocked && inDomainList(host, config.userAllowDomains.map(normalizeTargetHost));
  if (blocked) signals.push(finding('user-blocked', 5, '連結網域在你的封鎖清單裡', evidence));
  if (!allowed && inDomainList(host, SHORTENERS)) {
    signals.push(finding('shortener', 1, '連結使用縮網址服務', evidence));
  }
  if (!allowed && signals.length && fromOrg && fromOrg !== targetOrg && !inDomainList(host, KNOWN_TRACKERS)) {
    signals.push(finding('sender-mismatch', 1, '可疑連結的網域與寄件者網域不同', evidence));
  }
  return signals;
}

export const checkLinks: Check = (mail: MailWithHtml, { config }) => {
  const findings = new Map<string, Signal>();
  const add = (signal: Signal) => {
    if (!findings.has(signal.id)) findings.set(signal.id, signal);
  };
  const fromOrg = registrableDomain(normalizeTargetHost(mail.from?.domain ?? ''));
  let scriptAnchors: Set<string> | undefined;

  for (const { href, text } of mail.links.slice(0, MAX_HTML_ITEMS)) {
    const target = classifyTarget(href);
    if (mail.html && target.reason !== 'too-long' && isScriptSchemeTarget(href)) {
      scriptAnchors ??= new Set((mail.htmlInfo ?? inspectHtml(mail.html)).anchors
        .filter(link => isScriptSchemeTarget(link.href)).map(link => link.href));
      if (scriptAnchors.has(href)) continue;
    }
    if (target.host) {
      for (const signal of checkWebLink(text, target.host, fromOrg, config)) add(signal);
    }
    if (target.reason === 'insecure-http') {
      add(finding('insecure-http', 0, '連結使用未加密的 HTTP', shortenHost(target.host)));
    } else if (target.reason === 'external-app') {
      add(finding('external-app', 0, '連結會要求開啟外部應用程式', target.scheme));
    } else if (target.reason === 'mailto') {
      add(finding('mailto', 0, '連結會開啟撰寫郵件功能', 'mailto'));
    } else if (target.reason === 'tel') {
      add(finding('tel', 0, '連結會開啟通話功能', 'tel'));
    } else if (target.action === 'block') {
      add(finding('unsafe-scheme', 3, '連結使用不安全的通訊協定', target.scheme));
    } else if (target.action === 'invalid') {
      add(finding('unrecognized-target', 0, '無法確認連結目的地'));
    }
  }
  return [...findings.values()];
};
