import { DEFAULT_CONFIG, DEFAULT_POLICY, samePolicy, type ScanPolicy } from '../core/config';
import { scanMail, type Analysis } from '../core/engine';
import { MAX_HTML_ITEMS } from '../core/parse/html-limits';
import { parseEml } from '../core/parse/mime';
import { createMail } from '../core/parse/mail';
import type { Link, ParsedMail } from '../core/types';
import { createPanelRoot, renderAnalysis } from '../ui/render';
import { startReports, verifyAttachments } from '../reputation/client';
import { showReports } from '../ui/reputation';
import { showLlmScore } from '../llm/client';
import type { createNavigationGuard } from './ntu-webmail/navigation';
import type { MailboxAdapter, OpenMessage } from './types';

const PANEL_ATTR = 'data-ntu-mail-scanner';

async function readMail(adapter: MailboxAdapter, msg: OpenMessage, verifyFiles: boolean): Promise<ParsedMail | null> {
  const raw = await adapter.fetchRawEml(msg).catch(() => {
    console.warn(`[ntu-mail-scanner] ${adapter.name}: could not fetch the raw mail`);
    return null;
  });
  if (raw) {
    try {
      return await parseEml(raw, DEFAULT_CONFIG, { verifyFiles });
    } catch {
      console.warn(`[ntu-mail-scanner] ${adapter.name}: raw source could not be parsed`);
    }
  }
  return { ...(adapter.readFromDom(msg) ?? createMail()), source: 'dom' };
}

function showPanel(msg: OpenMessage, result: Analysis, links: readonly Link[]) {
  document.querySelectorAll(`[${PANEL_ATTR}]`).forEach((e) => e.remove());
  const host = document.createElement('div');
  host.setAttribute(PANEL_ATTR, msg.id);
  msg.anchor.before(host);
  renderAnalysis(createPanelRoot(host), result, links);
  return host.shadowRoot!.querySelector<HTMLElement>('.panel')!;
}

export interface OpenMailScanner {
  /** Turn scanning of opened mails on or off; turning it off removes the panel. */
  setEnabled(on: boolean, policy?: ScanPolicy): void;
}

/**
 * Automatic scanning: watch the page and scan each time the user opens a new mail.
 * Starts disabled; call setEnabled(true) once the settings are loaded.
 */
export function startScanner(adapter: MailboxAdapter, navigation?: ReturnType<typeof createNavigationGuard>): OpenMailScanner {
  let stop: ReturnType<typeof startReports> | undefined;
  let enabled = false;
  let policy = DEFAULT_POLICY;
  let generation = 0;
  let lastId: string | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let observer: MutationObserver | null = null;

  const tick = async () => {
    if (!enabled) return;
    const msg = adapter.getOpenMessage();
    if (!msg || msg.id === lastId) return;
    stop?.();
    navigation?.clearEvidence();
    lastId = msg.id;
    const current = ++generation;
    try {
      const mail = await readMail(adapter, msg, verifyAttachments(policy));
      const active = adapter.getOpenMessage();
      if (enabled && current === generation && mail && active?.id === msg.id) {
        const analysis = scanMail(mail, policy);
        const panel = showPanel(active, analysis, mail.links);
        if (policy.linkScan && navigation) {
          navigation.setSource(msg.id, mail.links, mail.to.slice(0, MAX_HTML_ITEMS).map(recipient => recipient.address));
          if (mail.to.length <= MAX_HTML_ITEMS) navigation.showCleanup(msg.id, panel);
        }
        const valid = () => enabled && current === generation && panel.isConnected && adapter.getOpenMessage()?.id === msg.id;
        stop = startReports(mail, policy, 'open', msg.id, valid,
          (items, urls) => {
            showReports(panel, items, event => {
              if (event.isTrusted && enabled && current === generation && adapter.getOpenMessage()?.id === msg.id) stop?.refresh();
            });
            navigation?.setFlagged(msg.id, urls);
          });
        showLlmScore(panel, mail, analysis, policy, msg.id, valid);
      }
    } catch {
      console.error(`[ntu-mail-scanner] ${adapter.name}: scan failed`);
    }
  };

  return {
    setEnabled(on, next = DEFAULT_POLICY) {
      if (on === enabled && samePolicy(policy, next)) return;
      policy = next;
      stop?.();
      navigation?.clearEvidence();
      generation++;
      observer?.disconnect();
      observer = null;
      clearTimeout(timer);
      lastId = null; // scan the same mail again if turned back on
      document.querySelectorAll(`[${PANEL_ATTR}]`).forEach((e) => e.remove());
      enabled = on;
      if (on) {
        // The page changes often; wait until it has been quiet for 300 ms before checking.
        observer = new MutationObserver(() => {
          clearTimeout(timer);
          timer = setTimeout(tick, 300);
        });
        observer.observe(document.body, { childList: true, subtree: true });
        void tick();
      }
    },
  };
}
