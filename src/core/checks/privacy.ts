import { inspectHtml, type MailWithHtml } from '../parse/html';
import type { Check, Signal } from '../types';

const RESOURCE_ID = 'content.remote-resource';
export const PIXEL_ID = 'content.possible-pixel';

export function isPrivacySignal(signal: Signal): boolean {
  return signal.id === RESOURCE_ID || signal.id === PIXEL_ID;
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
