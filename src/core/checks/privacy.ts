import { inspectHtml, type MailWithHtml } from '../parse/html';
import { MAX_HTML_ITEMS } from '../parse/html-limits';
import { classifyTarget } from '../util/target';
import { createUrlPrivacyInspector } from '../util/url-privacy';
import { shortenHost } from './links';
import type { Check, Signal } from '../types';

const RESOURCE_ID = 'content.remote-resource';
export const PIXEL_ID = 'content.possible-pixel';

export function isLinkPrivacy(signal: Signal): boolean {
  return signal.id === 'link.tracking' || signal.id === 'link.personal-data';
}

export function isPrivacySignal(signal: Signal): boolean {
  return signal.id === RESOURCE_ID || signal.id === PIXEL_ID || isLinkPrivacy(signal);
}

export const checkPrivacy: Check = (mail: MailWithHtml) => {
  const privacy = (mail.htmlInfo ?? (mail.html ? inspectHtml(mail.html) : undefined))?.privacy;
  if (!privacy) return [];
  const { remoteResources, possiblePixels, hostCount, resourceHost, pixelHost } = privacy;
  const signals: Signal[] = [];
  if (remoteResources) signals.push({
    id: RESOURCE_ID,
    category: 'content',
    points: 0,
    title: `外部資源 ${remoteResources} 個（${hostCount} 個主機）`,
    ...(resourceHost ? { evidence: resourceHost } : {}),
  });
  if (possiblePixels) signals.push({
    id: PIXEL_ID,
    category: 'content',
    points: 0,
    title: `疑似追蹤像素 ${possiblePixels} 個`,
    ...(pixelHost ? { evidence: pixelHost } : {}),
  });
  return signals;
};

export const checkUrlPrivacy: Check = mail => {
  const inspectUrl = createUrlPrivacyInspector(mail.to.slice(0, MAX_HTML_ITEMS).map(recipient => recipient.address));
  const tracking = new Set<string>();
  const personal = new Set<string>();
  const classes = new Set<string>();
  for (const { href } of mail.links.slice(0, MAX_HTML_ITEMS)) {
    const flags = inspectUrl(href);
    if (flags.tracking) tracking.add(href);
    if (!flags.personal) continue;
    personal.add(href);
    if (flags.email) classes.add('電子信箱');
    if (flags.student) classes.add('收件者學號');
    if (!flags.email && !flags.student) classes.add('收件者識別碼');
  }
  const signals: Signal[] = [];
  function add(urls: Set<string>, id: string, title: string) {
    const first = urls.values().next().value;
    if (!first) return;
    signals.push({
      id, category: 'link', points: 0, title: `${urls.size} 個連結${title}`,
      evidence: shortenHost(classifyTarget(first).host),
    });
  }
  add(tracking, 'link.tracking', '可能追蹤點擊');
  add(personal, 'link.personal-data', '可能包含' + [...classes].join('、'));
  return signals;
};
