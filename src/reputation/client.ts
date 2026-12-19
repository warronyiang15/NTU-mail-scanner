import type { ScanPolicy } from '../core/config';
import type { MailWithHtml } from '../core/parse/html';
import { parseAttachmentFilename } from '../core/util/filename';
import { classifyTarget } from '../core/util/target';
import { encodeBytes, fileMode, MAX_FILES, MAX_LINKS, publicUrl, sha256 } from './policy';
import { flagged, PORT, type Item, type Report, type RequestItem, type Scope, type Source } from './types';

export function verifyAttachments({ attachmentScan, vt }: ScanPolicy) {
  return attachmentScan && !!vt?.ready && (vt.hashes || vt.uploads);
}

export function startReports(
  mail: MailWithHtml, policy: ScanPolicy, source: Source, id: string, valid: () => boolean,
  update: (items: Item[], flaggedLinks: string[]) => void,
): () => void {
  const vt = policy.vt;
  if (!vt?.enabled || mail.source !== 'eml') return () => {};
  const scope: Scope = { source, id, revision: vt.revision, complete: !mail.sourceCapped };
  const items = new Map<string, Item>();
  const links = new Map<string, string>();
  let port: chrome.runtime.Port | undefined;
  let heartbeat: ReturnType<typeof setInterval> | undefined;
  let closed = false;

  function stop() {
    if (closed) return;
    closed = true;
    clearInterval(heartbeat);
    port?.disconnect();
  }
  function publish() {
    if (closed || !valid()) return stop();
    const matches: string[] = [];
    for (const [slot, item] of items) if (flagged(item) && links.has(slot)) matches.push(links.get(slot)!);
    update([...items.values()], matches);
    if (![...items.values()].some(item => item.state === 'pending')) stop();
  }
  function fail() {
    for (const [slot, item] of items) if (item.state === 'pending') items.set(slot, { ...item, state: 'failed' });
    publish();
  }
  function send(item: RequestItem) {
    if (closed || !valid()) return stop();
    try {
      if (!port) {
        port = chrome.runtime.connect({ name: PORT });
        port.onDisconnect.addListener(fail);
        port.onMessage.addListener((msg: { slot: string; report: Report; check?: string }) => {
          if (closed || !valid()) return stop();
          if (msg.check) return port?.postMessage({ check: msg.check });
          const prior = items.get(msg.slot);
          if (prior?.state !== 'pending') return;
          items.set(msg.slot, { ...prior, ...msg.report });
          publish();
        });
        heartbeat = setInterval(() => {
          if (!valid()) return stop();
          port?.postMessage({ ping: true });
        }, 20000);
      }
      port.postMessage({ scope, item });
    } catch { fail(); }
  }

  const tasks: Array<() => Promise<void>> = [];
  const state = (enabled: boolean, eligible: boolean) =>
    !enabled ? 'disabled' : !vt.ready ? 'skipped' : !eligible ? 'excluded' : 'pending';
  if (policy.linkScan) mail.links.slice(0, MAX_LINKS).forEach(({ href }, index) => {
    const { host } = classifyTarget(href);
    if (!host) return;
    const slot = 'u' + index;
    const value = scope.complete ? publicUrl(href) : undefined;
    const item: Item = { mode: 'url', index, label: host.slice(0, 253), state: state(vt.urls, !!value) };
    items.set(slot, item);
    if (value && item.state === 'pending') {
      links.set(slot, href);
      tasks.push(async () => send({ kind: 'url', index, value }));
    }
  });
  if (policy.attachmentScan) mail.attachments.slice(0, MAX_FILES).forEach((file, index) => {
    const kind = fileMode(file, policy, scope.complete && 'verified' in file && file.verified === true);
    const item: Item = { index, mode: kind ?? 'hash', label: parseAttachmentFilename(file.filename).displayName,
      state: state(vt.uploads || vt.hashes, !!kind) };
    items.set('f' + index, item);
    if (kind && file.content) tasks.push(async () => {
      const bytes = file.content!;
      const value = await sha256(bytes);
      if (closed || !valid()) return stop();
      send({ kind, index, value, size: file.size, ...(kind === 'upload' ? {
        filename: file.filename, mimeType: file.mimeType, data: encodeBytes(bytes),
      } : {}) });
    });
  });
  if (policy.linkScan && mail.links.length > MAX_LINKS) items.set('moreLinks',
    { index: MAX_LINKS, label: '其餘連結', mode: 'url', state: 'skipped' });
  if (policy.attachmentScan && mail.attachments.length > MAX_FILES) items.set('moreFiles',
    { index: MAX_FILES, label: '其餘附件', mode: 'hash', state: 'skipped' });
  publish();
  void (async () => {
    for (const task of tasks) {
      if (closed || !valid()) return stop();
      await task();
    }
  })().catch(fail);
  return stop;
}
