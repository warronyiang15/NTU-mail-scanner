import { DEFAULT_CONFIG } from '../../core/config';
import { evaluateLink, riskyFilename, shortenHost } from '../../core/checks/links';
import { MAX_HTML_ITEMS } from '../../core/parse/html-limits';
import type { Link } from '../../core/types';
import { displayedHost } from '../../core/util/confusables';
import { classifyTarget, type TargetDecision } from '../../core/util/target';
import { showNavigationDialog, type NavigationNotice } from '../../ui/navigation-dialog';
import { parseMessageLocation } from './roundcube';

export type MessageLink = HTMLAnchorElement | HTMLAreaElement;

const CONFIRM_DETAILS: Readonly<Record<string, string>> = {
  'link.insecure-http': 'HTTP 連線未加密，傳送的資料可能被讀取或修改',
  'link.external-app': '這個連結會要求瀏覽器開啟其他應用程式，請確認你信任寄件者與此操作',
};

export function readTarget(link: MessageLink) {
  const raw = link.getAttribute('href') ?? '';
  const decision = classifyTarget(raw);
  const resolved = link.href;
  if (decision.action === 'invalid' || decision.action === 'block') return { raw, resolved, decision };

  const expected = decision.destination ?? new URL(raw.trim(), location.href).href;
  if (resolved !== expected) return { raw, resolved, decision: classifyTarget('') };
  return { raw, resolved, decision };
}

interface MessageScope {
  id: string;
  body: HTMLElement;
}

interface MessageEvidence extends MessageScope {
  downloads: Set<string>;
  sourceHosts: Map<string, string>;
  flagged: Set<string>;
}

function currentMessage(): MessageScope | null {
  const body = document.getElementById('messagebody');
  const message = parseMessageLocation(location.href);
  return body && message ? { id: `${message.mbox}/${message.uid}`, body } : null;
}

function sameMessage(a: MessageScope | null | undefined, b: MessageScope | null): boolean {
  return !!a && !!b && a.id === b.id && a.body === b.body;
}

function readLink(link: MessageLink) {
  return {
    ...readTarget(link),
    label: link.textContent || link.getAttribute('alt') || '',
    downloadName: link.getAttribute('download') ?? undefined,
  };
}

function noticeFor(link: ReturnType<typeof readLink>, evidence?: MessageEvidence): NavigationNotice | null {
  const target = link.decision;
  const { scheme } = target;
  const result = evaluateLink(target, link.label, { config: DEFAULT_CONFIG }, {
    sourceHost: evidence?.sourceHosts.get(link.raw), downloadName: link.downloadName,
    sourceDownload: evidence?.downloads.has(link.raw),
  });
  const host = result.invalidDomain ? '' : shortenHost(target.host);
  if (result.action === 'block') {
    const reason = target.action === 'block' ? '此協定可能執行程式或存取本機資源。' : '此網域已列入你的封鎖清單。';
    return { scheme, host, action: 'block', reason };
  }
  if (result.action === 'invalid') {
    const reason = result.invalidDomain ? '無法驗證連結的網域格式。'
      : target.reason === 'unknown-scheme' ? '不支援此連結協定，無法確認要開啟的應用程式。'
      : '連結格式有誤或無法確認實際目的地。';
    return { scheme, host, action: 'invalid', reason };
  }

  const flagged = host && evidence?.flagged.has(link.raw);
  if (result.action === 'pass' && !flagged) return null;
  const reasons = result.confirmation.map(signal => CONFIRM_DETAILS[signal.id] ?? signal.title);
  if (flagged) reasons.push('VirusTotal 報告有引擎將此連結標記為惡意或可疑');
  const reference = result.domainWarning?.reference;
  const shown = result.displayMismatch?.shown;
  return {
    scheme, host, action: 'confirm', reason: reasons.join('。') + '。',
    reference: reference ? shortenHost(reference) : undefined,
    displayedHost: shown && shown !== reference ? shortenHost(shown) : undefined,
    redirectHost: result.redirectHost ? shortenHost(result.redirectHost) : undefined,
  };
}

function launch(destination: string, externalApp: boolean) {
  if (externalApp) window.location.assign(destination);
  else window.open(destination, '_blank', 'noopener,noreferrer');
}

export function createNavigationGuard(prompt = showNavigationDialog, navigate = launch) {
  let enabled = false;
  let generation = 0;
  let evidence: MessageEvidence | undefined;
  let dialog: { close: () => void; revalidate: () => ReturnType<typeof readLink> | null } | undefined;

  function clearEvidence() {
    generation++;
    evidence = undefined;
    dialog?.close();
  }

  function evidenceFor(messageId: string) {
    const message = currentMessage();
    if (evidence && !sameMessage(evidence, message)) clearEvidence();
    if (!enabled || message?.id !== messageId) return;
    return evidence ??= { ...message, sourceHosts: new Map(), downloads: new Set(), flagged: new Set() };
  }

  function refreshDialog() {
    if (dialog && !dialog.revalidate()) dialog.close();
  }

  function domainPolicy() {
    return JSON.stringify([DEFAULT_CONFIG.userAllowDomains, DEFAULT_CONFIG.userBlockDomains]);
  }

  function activate(event: MouseEvent) {
    if (event.button !== (event.type === 'click' ? 0 : 1)) return;
    const element = event.target instanceof Element ? event.target
      : event.target instanceof Node ? event.target.parentElement : null;
    const link = element?.closest<MessageLink>('a[href],area[href]');
    const message = currentMessage();
    if (evidence && !sameMessage(evidence, message)) clearEvidence();
    if (!link || !message?.body.contains(link)) return;
    const page = location.href;
    const snapshot = readLink(link);
    const notice = noticeFor(snapshot, evidence);
    if (!notice) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (dialog) return;

    const noticeKey = JSON.stringify(notice);
    const policy = domainPolicy();
    const version = generation;
    const changed = (records: MutationRecord[]) => records.some(record =>
      link.contains(record.target) ||
      [...record.removedNodes].some(node => node.contains(link) || node === message.body));
    const observer = new MutationObserver(records => {
      if (changed(records)) close();
    });
    const revalidate = () => {
      if (changed(observer.takeRecords()) || !enabled || version !== generation ||
          page !== location.href || policy !== domainPolicy() ||
          !sameMessage(message, currentMessage()) || !link.isConnected || !message.body.contains(link)) return null;
      const current = readLink(link);
      if (current.raw !== snapshot.raw || current.resolved !== snapshot.resolved ||
          current.label !== snapshot.label || current.downloadName !== snapshot.downloadName ||
          JSON.stringify(noticeFor(current, evidence)) !== noticeKey) return null;
      return current;
    };
    let removeDialog: (() => void) | undefined;
    const close = () => {
      if (dialog?.close !== close) return;
      dialog = undefined;
      observer.disconnect();
      removeDialog?.();
      if (link.isConnected) link.focus({ preventScroll: true });
    };
    dialog = { close, revalidate };
    observer.observe(document, { childList: true, subtree: true });
    observer.observe(link, { attributes: true, subtree: true, characterData: true, childList: true });
    try {
      removeDialog = prompt(notice, approved => {
        if (dialog?.close !== close) return;
        const stale = changed(observer.takeRecords());
        close();
        if (!approved || stale || notice.action !== 'confirm') return;
        const target = revalidate()?.decision;
        if (target?.destination) navigate(target.destination, target.reason === 'external-app');
      });
      if (dialog?.close !== close) removeDialog();
    } catch {
      close();
    }
  }

  return {
    setEnabled(on: boolean) {
      if (on === enabled) return;
      enabled = on;
      if (on) {
        window.addEventListener('click', activate, true);
        window.addEventListener('auxclick', activate, true);
        window.addEventListener('pagehide', clearEvidence);
        window.addEventListener('popstate', clearEvidence);
      } else {
        window.removeEventListener('click', activate, true);
        window.removeEventListener('auxclick', activate, true);
        window.removeEventListener('pagehide', clearEvidence);
        window.removeEventListener('popstate', clearEvidence);
        clearEvidence();
      }
    },
    clearEvidence,
    setSource(messageId: string, links: readonly Link[]) {
      const current = evidenceFor(messageId);
      if (!current) return;
      const sourceHosts = new Map<string, string>();
      current.downloads.clear();
      for (const link of links.slice(0, MAX_HTML_ITEMS)) {
        const { href, text } = link;
        if (!classifyTarget(href).host) continue;
        if ('downloadName' in link && typeof link.downloadName === 'string' && riskyFilename(link.downloadName)) current.downloads.add(href);
        const shown = displayedHost(text);
        const previous = sourceHosts.get(href);
        sourceHosts.set(href, previous === undefined || previous === shown ? shown : '');
      }
      current.sourceHosts = sourceHosts;
      refreshDialog();
    },
    setFlagged(messageId: string, urls: readonly string[]) {
      const current = evidenceFor(messageId);
      if (!current) return;
      current.flagged = new Set(urls.slice(0, MAX_HTML_ITEMS).filter(url => classifyTarget(url).host));
      refreshDialog();
    },
  };
}
