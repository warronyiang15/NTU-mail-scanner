import type { ScanPolicy } from '../core/config';
import type { MailWithHtml } from '../core/parse/html';
import { parseAttachmentFilename } from '../core/util/filename';
import { classifyTarget } from '../core/util/target';
import { encodeBytes, fileMode, MAX_FILE, MAX_FILES, MAX_LINKS, sha256, urlDecision } from './policy';
import { flagged, HOURLY_LIMIT_REASON, PORT, type Item, type Report, type RequestItem, type Scope, type Source } from './types';

export function verifyAttachments({ attachmentScan, vt }: ScanPolicy) {
  return attachmentScan && !!vt?.ready && (vt.hashes || vt.uploads);
}

export function startReports(
  mail: MailWithHtml, policy: ScanPolicy, source: Source, id: string, valid: () => boolean,
  update: (items: Item[], flaggedLinks: string[]) => void,
): (() => void) & { refresh: () => void } {
  const vt = policy.vt;
  if (!vt?.enabled || mail.source !== 'eml') return Object.assign(() => {}, { refresh() {} });
  const scope: Scope = { source, id, revision: vt.revision, complete: !mail.sourceCapped };
  const items = new Map<string, Item>();
  const links = new Map<string, string>();
  const requests = new Map<string, RequestItem>();
  const warnings = new Set<string>();
  let port: chrome.runtime.Port | undefined;
  let heartbeat: ReturnType<typeof setInterval> | undefined;
  let closed = false;

  const listening = vt.urls && vt.urlMode !== 'always' && policy.linkScan && scope.complete && vt.ready;
  const decisions = new Set<string>();
  function decided(msg: { type?: string; key?: string }, sender: chrome.runtime.MessageSender) {
    if (sender.id !== chrome.runtime.id || sender.tab || msg?.type !== 'vt/decided' || !msg.key || closed) return;
    if ([...items.values()].some(item => item.mode === 'url' && item.state === 'pending')) decisions.add(msg.key);
    for (const [slot, item] of items) {
      if (item.state === 'ask' && item.choiceKey === msg.key) resume(slot);
    }
  }
  function resume(slot: string) {
    const request = requests.get(slot);
    const item = items.get(slot);
    if (!request || !item) return;
    items.set(slot, { ...item, state: 'pending', choiceKey: undefined });
    publish();
    send(request);
  }
  if (listening) chrome.runtime.onMessage.addListener(decided);

  function stop() {
    if (closed) return;
    closed = true;
    if (listening) chrome.runtime.onMessage.removeListener(decided);
    requests.clear();
    disconnect();
  }
  function disconnect() {
    clearInterval(heartbeat);
    const previous = port;
    port = undefined;
    previous?.disconnect();
  }
  function publish() {
    if (closed || !valid()) return stop();
    const results = [...items.values()];
    if (!results.some(item => item.state === 'pending')) {
      decisions.clear();
      disconnect();
    }
    update(results, [...warnings].map(slot => links.get(slot)!));
  }
  function fail() {
    for (const [slot, item] of items) if (item.state === 'pending') items.set(slot, { ...item, state: 'failed' });
    publish();
  }
  function send(item: RequestItem) {
    if (closed || !valid()) return stop();
    const slot = (item.kind === 'url' ? 'u' : 'f') + item.index;
    if (items.get(slot)?.state !== 'pending') return;
    const { data, ...metadata } = item;
    requests.set(slot, metadata);
    try {
      if (!port) {
        port = chrome.runtime.connect({ name: PORT });
        const active = port;
        port.onDisconnect.addListener(() => { if (port === active) fail(); });
        port.onMessage.addListener((msg: { slot: string; report: Report; check?: string }) => {
          if (active !== port) return;
          if (closed || !valid()) return stop();
          if (msg.check) return port?.postMessage({ check: msg.check });
          const prior = items.get(msg.slot);
          if (prior?.state !== 'pending') return;
          if (links.has(msg.slot)) {
            if (flagged(msg.report)) warnings.add(msg.slot);
            else if (msg.report.state === 'clear') warnings.delete(msg.slot);
          }
          const { mode, index, label } = prior;
          items.set(msg.slot, { mode, index, label, ...msg.report });
          const current = items.get(msg.slot)!;
          if (current.state === 'ask' && current.choiceKey && decisions.has(current.choiceKey)) resume(msg.slot);
          else publish();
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
    const { value, reason } = scope.complete ? urlDecision(href)
      : { value: undefined, reason: '信件內容不完整，未傳送網址' };
    const item: Item = { mode: 'url', index, label: host.slice(0, 253), state: state(vt.urls, !!value) };
    if (item.state === 'excluded') item.reason = reason;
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
    if (item.state === 'excluded') {
      item.reason = !scope.complete || !('verified' in file && file.verified) ? '無法確認完整附件，未傳送'
        : !file.size || file.size > MAX_FILE ? '附件為空或超過 4 MiB'
        : '不符合目前的附件上傳或雜湊查詢設定';
    }
    items.set('f' + index, item);
    if (kind && file.content) tasks.push(async () => {
      const bytes = file.content!;
      const value = await sha256(bytes);
      if (closed || !valid()) return stop();
      send({ kind, index, value, size: file.size, ...(kind === 'upload' ? {
        filename: file.filename, mimeType: file.mimeType, data: encodeBytes(bytes),
      } : vt.hashExtensions ? { filename: file.filename } : {}) });
    });
  });
  if (policy.linkScan && mail.links.length > MAX_LINKS) items.set('moreLinks',
    { index: MAX_LINKS, label: '其餘連結', mode: 'url', state: 'skipped', reason: '超過單封信件的連結上限' });
  if (policy.attachmentScan && mail.attachments.length > MAX_FILES) items.set('moreFiles',
    { index: MAX_FILES, label: '其餘附件', mode: 'hash', state: 'skipped', reason: '超過單封信件的附件上限' });
  publish();
  void (async () => {
    if (listening) {
      scope.fingerprint = await sha256(new TextEncoder().encode(JSON.stringify([
        mail.headers.filter(header => !['status', 'x-status', 'x-keywords'].includes(header.key)),
        mail.subject, mail.links.slice(0, MAX_LINKS).map(link => link.href),
      ])));
    }
    for (const task of tasks) {
      if (closed || !valid()) return stop();
      await task();
    }
  })().catch(fail);
  function refresh() {
    if (closed || !valid()) return stop();
    const waiting = [...items.values()].some(item => item.state === 'pending');
    const limited = [...items.values()].some(item => item.reason === HOURLY_LIMIT_REASON);
    const retry = [...requests].filter(([slot]) => {
      const item = items.get(slot)!;
      if (item.state === 'ask' || item.state === 'excluded') return false;
      if (item.reason === HOURLY_LIMIT_REASON) {
        return item.mode !== 'upload' && !!item.resetAt && Date.now() >= item.resetAt * 1000;
      }
      return (!waiting && !limited) || item.state === 'failed' || item.state === 'skipped';
    });
    for (const [slot] of retry) {
      const { mode, index, label } = items.get(slot)!;
      items.set(slot, { mode, index, label, state: 'pending' });
    }
    publish();
    for (const [, request] of retry) send({ ...request, refresh: true });
  }
  return Object.assign(stop, { refresh });
}
