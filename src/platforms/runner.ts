import { DEFAULT_CONFIG } from '../core/config';
import { analyzeMail } from '../core/engine';
import { parseEml } from '../core/parse/mime';
import type { ParsedMail, Verdict } from '../core/types';
import { createPanelRoot, renderVerdict } from '../ui/render';
import type { MailboxAdapter, OpenMessage } from './types';

const PANEL_ATTR = 'data-ntu-mail-scanner';

/**
 * Development aid: log what the scanner read from each mail to the DevTools console
 * (in the frame that shows the mail). Turn off before release.
 */
const DEBUG = true;

function logMail(adapter: MailboxAdapter, mail: ParsedMail, verdict: Verdict): void {
  if (!DEBUG) return;
  console.info(`[ntu-mail-scanner] ${adapter.name}: read mail`, {
    source: mail.source,
    from: mail.from,
    replyTo: mail.replyTo.map((a) => a.address),
    subject: mail.subject,
    textPreview: mail.text.slice(0, 200),
    links: mail.links.map((l) => l.href),
    attachments: mail.attachments.map((a) => `${a.filename} (${a.mimeType}, ${a.size} B)`),
    // Every Authentication-Results header, top first: used to fill in trustedAuthservIds (SPEC Q3)
    authResultsHeaders: mail.headers.filter((h) => h.key === 'authentication-results').map((h) => h.value),
    trustedAuth: mail.auth,
    verdict,
  });

  // Plain-text copy of the Authentication-Results headers (top first), easy to copy and share.
  const authHeaders = mail.headers.filter((h) => h.key === 'authentication-results');
  console.info(
    authHeaders.length > 0
      ? `[ntu-mail-scanner] Authentication-Results headers (top first):\n${authHeaders
          .map((h, i) => `#${i + 1} ${h.value}`)
          .join('\n')}`
      : `[ntu-mail-scanner] no Authentication-Results headers (source: ${mail.source})`,
  );
}

async function readMail(adapter: MailboxAdapter, msg: OpenMessage): Promise<ParsedMail | null> {
  const raw = await adapter.fetchRawEml(msg).catch((err: unknown) => {
    console.warn(`[ntu-mail-scanner] ${adapter.name}: could not fetch the raw mail`, err);
    return null;
  });
  if (raw) return parseEml(raw, DEFAULT_CONFIG);
  return adapter.readFromDom(msg);
}

async function analyzeOpenMessage(adapter: MailboxAdapter, msg: OpenMessage): Promise<Verdict | null> {
  const mail = await readMail(adapter, msg);
  if (!mail) return null;
  const verdict = analyzeMail(mail, DEFAULT_CONFIG);
  logMail(adapter, mail, verdict);
  return verdict;
}

function showPanel(msg: OpenMessage, verdict: Verdict): void {
  document.querySelectorAll(`[${PANEL_ATTR}]`).forEach((e) => e.remove());
  const host = document.createElement('div');
  host.setAttribute(PANEL_ATTR, msg.id);
  msg.anchor.before(host);
  renderVerdict(createPanelRoot(host), verdict);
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
      const verdict = await analyzeOpenMessage(adapter, msg);
      if (enabled && verdict && adapter.getOpenMessage()?.id === msg.id) showPanel(msg, verdict);
    } catch (err) {
      console.error(`[ntu-mail-scanner] ${adapter.name}: scan failed`, err);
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
