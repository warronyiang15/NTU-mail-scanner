import { DEFAULT_CONFIG } from '../core/config';
import { analyzeMailDetailed, type Analysis } from '../core/engine';
import { parseEml } from '../core/parse/mime';
import type { ParsedMail } from '../core/types';
import { createPanelRoot, renderVerdict } from '../ui/render';
import type { MailboxAdapter, OpenMessage } from './types';

const PANEL_ATTR = 'data-ntu-mail-scanner';

async function readMail(adapter: MailboxAdapter, msg: OpenMessage): Promise<ParsedMail | null> {
  const raw = await adapter.fetchRawEml(msg).catch(() => {
    console.warn(`[ntu-mail-scanner] ${adapter.name}: could not fetch the raw mail`);
    return null;
  });
  if (raw) return parseEml(raw, DEFAULT_CONFIG);
  return adapter.readFromDom(msg);
}

async function analyzeOpenMessage(adapter: MailboxAdapter, msg: OpenMessage): Promise<Analysis | null> {
  const mail = await readMail(adapter, msg);
  return mail ? analyzeMailDetailed(mail, DEFAULT_CONFIG) : null;
}

function showPanel(msg: OpenMessage, { verdict, coverage }: Analysis): void {
  document.querySelectorAll(`[${PANEL_ATTR}]`).forEach((e) => e.remove());
  const host = document.createElement('div');
  host.setAttribute(PANEL_ATTR, msg.id);
  msg.anchor.before(host);
  renderVerdict(createPanelRoot(host), verdict, coverage.length > 0);
}

export interface OpenMailScanner {
  /** Turn scanning of opened mails on or off; turning it off removes the panel. */
  setEnabled(on: boolean): void;
}

/**
 * Automatic scanning: watch the page and scan each time the user opens a new mail.
 * Starts disabled; call setEnabled(true) once the settings are loaded.
 */
export function startScanner(adapter: MailboxAdapter): OpenMailScanner {
  let enabled = false;
  let lastId: string | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let observer: MutationObserver | null = null;

  const tick = async () => {
    if (!enabled) return;
    const msg = adapter.getOpenMessage();
    if (!msg || msg.id === lastId) return;
    lastId = msg.id;
    try {
      const result = await analyzeOpenMessage(adapter, msg);
      if (enabled && result && adapter.getOpenMessage()?.id === msg.id) showPanel(msg, result);
    } catch {
      console.error(`[ntu-mail-scanner] ${adapter.name}: scan failed`);
    }
  };

  return {
    setEnabled(on) {
      if (on === enabled) return;
      enabled = on;
      if (on) {
        // The page changes often; wait until it has been quiet for 300 ms before checking.
        observer = new MutationObserver(() => {
          clearTimeout(timer);
          timer = setTimeout(tick, 300);
        });
        observer.observe(document.body, { childList: true, subtree: true });
        void tick();
      } else {
        observer?.disconnect();
        observer = null;
        clearTimeout(timer);
        lastId = null; // scan the same mail again if turned back on
        document.querySelectorAll(`[${PANEL_ATTR}]`).forEach((e) => e.remove());
      }
    },
  };
}
