import { createMail } from '../../core/parse/mail';
import type { Link } from '../../core/types';
import { hostOf } from '../../core/util/domain';
import type { MailboxAdapter } from '../types';
import { fetchRawMail } from './fetch-raw';
import { parseMessageLocation } from './roundcube';

/**
 * NTU WebMail adapter (Roundcube, elastic skin, https://wmail1.cc.ntu.edu.tw/rc/). Owner: TBD
 *
 * The content script runs in every frame (manifest: all_frames). It only acts in a frame
 * whose URL shows a single mail: the preview iframe (#messagecontframe, _action=preview)
 * or the full view (_action=show). Every time the user opens a mail, Roundcube loads a new
 * document into that frame, so the script runs once per opened mail.
 */

/** Element the panel is inserted before: the mail body, i.e. just below the mail headers. */
function findAnchor(): HTMLElement | null {
  return document.querySelector<HTMLElement>('#messagebody') ?? (document.body.firstElementChild as HTMLElement | null);
}

export const ntuWebmailAdapter: MailboxAdapter = {
  name: 'ntu-webmail',

  getOpenMessage() {
    const loc = parseMessageLocation(location.href);
    const anchor = loc ? findAnchor() : null;
    if (!loc || !anchor) return null;
    return { id: `${loc.mbox}/${loc.uid}`, anchor };
  },

  async fetchRawEml() {
    const loc = parseMessageLocation(location.href);
    return loc ? fetchRawMail(loc) : null;
  },

  readFromDom() {
    // Fallback with partial data: only the body text and links.
    // TODO: read sender / subject / attachment names from the header area once its markup is confirmed.
    const body = document.querySelector<HTMLElement>('#messagebody');
    if (!body) return null;
    const links: Link[] = [...body.querySelectorAll<HTMLAnchorElement>('a[href]')].map((a) => ({
      href: a.href,
      text: (a.textContent ?? '').trim(),
      host: hostOf(a.href),
    }));
    return createMail({ source: 'dom', text: body.innerText, links });
  },
};
