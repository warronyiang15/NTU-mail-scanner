import { DEFAULT_CONFIG } from '../../core/config';
import { displayedHost, inspectDomain } from '../../core/util/confusables';
import { isBlockedLinkHost } from '../../core/checks/links';
import { classifyTarget, type TargetDecision } from '../../core/util/target';
import { showNavigationDialog, type NavigationNotice } from '../../ui/navigation-dialog';
import { parseMessageLocation } from './roundcube';

export type MessageLink = HTMLAnchorElement | HTMLAreaElement;

export function readTarget(link: MessageLink) {
  const raw = link.getAttribute('href') ?? '';
  const decision = classifyTarget(raw);
  const resolved = link.href;
  if (decision.action === 'invalid' || decision.action === 'block') return { raw, resolved, decision };

  const expected = decision.destination ?? new URL(raw.trim(), location.href).href;
  if (resolved !== expected) return { raw, resolved, decision: classifyTarget('') };
  return { raw, resolved, decision };
}

function noticeFor(target: TargetDecision, label: string): NavigationNotice | null {
  const { scheme, host, action } = target;
  if ((scheme === 'https' || scheme === 'http') && host && isBlockedLinkHost(host, DEFAULT_CONFIG)) {
    return { scheme, host, action: 'block', reason: '此網域已列入你的封鎖清單。' };
  }
  if (host && (scheme === 'https' || scheme === 'http')) {
    const warning = inspectDomain(host, displayedHost(label));
    if (warning === 'invalid') return { scheme, host: '', action: 'invalid', reason: '無法驗證連結的網域格式。' };
    if (warning) {
      const reason = warning.reference
        ? '實際網域與另一個網域外觀相似，請仔細核對目的地。'
        : '網域含有容易與其他字元混淆的字元，請確認目的地。';
      return { scheme, host, action: 'confirm', reference: warning.reference,
        reason: reason + (scheme === 'http' ? '此連線也未加密。' : '') };
    }
  }
  if (action === 'pass') return null;
  if (action === 'confirm') {
    const reason = target.reason === 'insecure-http'
      ? 'HTTP 連線未加密，傳送的資料可能被讀取或修改。'
      : '這個連結會要求瀏覽器開啟其他應用程式。請確認你信任寄件者與此操作。';
    return { scheme, host, action, reason };
  }
  const reason = action === 'block' ? '此協定可能執行程式或存取本機資源。'
    : target.reason === 'unknown-scheme' ? '不支援此連結協定，無法確認要開啟的應用程式。'
    : '連結格式有誤或無法確認實際目的地。';
  return { scheme, host, action, reason };
}

function launch(destination: string, externalApp: boolean) {
  if (externalApp) window.location.assign(destination);
  else window.open(destination, '_blank', 'noopener,noreferrer');
}

export function createNavigationGuard(prompt = showNavigationDialog, navigate = launch) {
  let enabled = false;
  let dismiss: (() => void) | undefined;
  const cancel = () => dismiss?.();

  function activate(event: MouseEvent) {
    if (event.button !== (event.type === 'click' ? 0 : 1)) return;
    if (!(event.target instanceof Element)) return;
    const link = event.target.closest<MessageLink>('a[href],area[href]');
    const body = document.getElementById('messagebody');
    if (!link || !body?.contains(link) || !parseMessageLocation(location.href)) return;
    const page = location.href;
    const snapshot = readTarget(link);
    const label = () => link.textContent || link.getAttribute('alt') || '';
    const originalLabel = label();
    const notice = noticeFor(snapshot.decision, originalLabel);
    if (!notice) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (dismiss) return;

    const changed = (records: MutationRecord[]) => records.some(record =>
      link.contains(record.target) ||
      [...record.removedNodes].some(node => node.contains(link) || node === body));
    const observer = new MutationObserver(records => {
      if (changed(records)) close();
    });
    const close = () => {
      if (dismiss !== close) return;
      dismiss = undefined;
      observer.disconnect();
      removeDialog();
      if (link.isConnected) link.focus({ preventScroll: true });
    };
    const removeDialog = prompt(notice, approved => {
      if (dismiss !== close) return;
      const stale = changed(observer.takeRecords());
      close();
      if (!approved || stale || !enabled || notice.action !== 'confirm' || page !== location.href ||
          !link.isConnected || body !== document.getElementById('messagebody') || !body.contains(link)) return;
      const current = readTarget(link);
      const target = current.decision;
      if (current.raw !== snapshot.raw || current.resolved !== snapshot.resolved || label() !== originalLabel ||
          !target.destination || noticeFor(target, originalLabel)?.action !== 'confirm') return;
      navigate(target.destination, target.reason === 'external-app');
    });
    dismiss = close;
    observer.observe(document, { childList: true, subtree: true });
    observer.observe(link, { attributes: true, attributeFilter: ['href', 'alt'], subtree: true, characterData: true, childList: true });
  }

  return {
    setEnabled(on: boolean) {
      if (on === enabled) return;
      enabled = on;
      if (on) {
        window.addEventListener('click', activate, true);
        window.addEventListener('auxclick', activate, true);
        window.addEventListener('pagehide', cancel);
        window.addEventListener('popstate', cancel);
      } else {
        window.removeEventListener('click', activate, true);
        window.removeEventListener('auxclick', activate, true);
        window.removeEventListener('pagehide', cancel);
        window.removeEventListener('popstate', cancel);
        cancel();
      }
    },
  };
}
