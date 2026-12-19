import { withDefaults, type Settings } from '../platforms/settings';
import { parseMessageLocation } from '../platforms/ntu-webmail/roundcube';
import { fileMode, HASH, MAX_FILE, MAX_FILES, MAX_LINKS, publicUrl, sha256, uploadName, validOptions } from './policy';
import { ReputationQueue, type Job } from './queue';
import { OFF, ORIGIN, PORT, type Options, type RequestItem, type Scope } from './types';

const store = chrome.storage.local;
const restricted = store.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }).then(() => true, () => false);
const popup = chrome.runtime.getURL('popup/popup.html');
const mail = 'https://wmail1.cc.ntu.edu.tw/rc/';
const keyPattern = /^[a-f0-9]{64}$/i;
const access = () => chrome.permissions.contains({ origins: [ORIGIN] });

function localSwitchesValid(stored: unknown) {
  if (stored === undefined) return true;
  if (!stored || typeof stored !== 'object' || Array.isArray(stored)) return false;
  return Object.keys(withDefaults(null)).every(k => !(k in stored) || typeof (stored as Record<string, unknown>)[k] === 'boolean');
}

function trusted(sender: chrome.runtime.MessageSender) {
  return sender.id === chrome.runtime.id && (sender.url === popup ||
    (sender.tab?.id !== undefined && sender.url?.startsWith(mail)));
}

function sanitize({ enabled, urls, hashes, uploads, extensions }: Options) {
  return { enabled, urls, hashes, uploads, extensions };
}

async function current() {
  const secure = await restricted;
  const saved = await store.get(secure ? ['settings', 'vt', 'vtKey', 'vtInvalid', 'vtRevision', 'vtKeyId'] : ['settings']);
  const settings = withDefaults(saved.settings);
  const key = typeof saved.vtKeyId === 'string' && typeof saved.vtKey === 'string' && keyPattern.test(saved.vtKey) ? saved.vtKey : '';
  const setup = !key ? 'key' : saved.vtInvalid === saved.vtKeyId ? 'invalid' : !await access() ? 'permission' : 'configured';
  const valid = typeof saved.vtRevision === 'string' && /^[a-f0-9-]{36}$/.test(saved.vtRevision) &&
    validOptions(saved.vt) && localSwitchesValid(saved.settings);
  const options = valid ? sanitize(saved.vt as Options) : OFF;
  const revision = [valid ? saved.vtRevision : 'off', ...Object.values(settings), setup].join(':');
  settings.vt = { ...options, revision, ready: options.enabled && setup === 'configured', setup };
  return { settings, key, keyId: saved.vtKeyId };
}

async function configure(msg: { options: Options; key?: string; forget?: boolean }) {
  if (!await restricted) return false;
  if (msg.forget === true) {
    await store.remove(['vt', 'vtKey', 'vtInvalid', 'vtRevision', 'vtKeyId']);
    await chrome.storage.session.remove('vtUploads');
    await chrome.permissions.remove({ origins: [ORIGIN] });
    return true;
  }
  if (!validOptions(msg.options)) return false;
  const { key, settings } = await current();
  if (msg.key && (typeof msg.key !== 'string' || !keyPattern.test(msg.key))) return false;
  if (msg.options.enabled && (!await access() || (!msg.key && (!key || settings.vt?.setup === 'invalid')))) return false;
  await store.set({ vt: sanitize(msg.options), vtRevision: crypto.randomUUID(),
    ...(msg.key ? { vtKey: msg.key, vtKeyId: crypto.randomUUID(), vtInvalid: false } : {}) });
  return true;
}

function matches(sender: chrome.runtime.MessageSender, scope: Scope) {
  if (!scope || typeof scope.id !== 'string' || !scope.id || scope.id.length > 512 ||
      typeof scope.revision !== 'string' || typeof scope.complete !== 'boolean') return false;
  if (sender.url === popup) return scope.source === 'manual' && /^[a-f0-9-]{36}$/.test(scope.id);
  const loc = parseMessageLocation(sender.url!);
  if (scope.source === 'open') return loc && scope.id === loc.mbox + '/' + loc.uid;
  return scope.source === 'list' && !loc && sender.frameId === 0 && /^.+\/[1-9]\d{0,9}$/.test(scope.id);
}

interface Context {
  keyId?: string;
  scope: Scope;
  sender: chrome.runtime.MessageSender;
  item: RequestItem;
  alive: () => Promise<boolean>;
}

function permitted({ scope, sender, item }: Context, settings: Settings) {
  const vt = settings.vt;
  if (!vt?.ready || !matches(sender, scope) || scope.revision !== vt.revision ||
      (scope.source === 'list' && !settings.listScan) || (scope.source === 'open' && !settings.openScan)) return false;
  if (!item || !Number.isInteger(item.index) || item.index < 0 || typeof item.value !== 'string') return false;
  if (item.kind === 'url') return scope.complete && settings.linkScan && vt.urls && item.index < MAX_LINKS &&
    item.value.length <= 4096 && publicUrl(item.value) === item.value;
  if (!settings.attachmentScan || !scope.complete || item.index >= MAX_FILES || !HASH.test(item.value) ||
      !Number.isInteger(item.size) || !item.size || item.size < 1 || item.size > MAX_FILE) return false;
  if (item.kind === 'hash') return vt.hashes && item.data === undefined;
  return item.kind === 'upload' && typeof item.filename === 'string' && item.filename.length <= 16384 &&
    typeof item.mimeType === 'string' && item.mimeType.length <= 1024 && uploadName(item.filename, vt);
}

const contexts = new WeakMap<Job, Context>();
const pendingHashes = new Set<Context>();
const interrupted = new Set<string>();
const identity = ({ scope, item }: Context) => JSON.stringify([scope.id, item.index, item.value]);
const queue = new ReputationQueue({
  async authorize(job) {
    const context = contexts.get(job);
    if (!context || !job.valid() || !await context.alive()) return null;
    const { settings, key, keyId } = await current();
    if (typeof keyId !== 'string') return null;
    context.keyId = keyId;
    return job.valid() && permitted(context, settings) ? key : null;
  },
  readQuota: async () => (await store.get('vtQuota')).vtQuota,
  writeQuota: value => store.set({ vtQuota: value }),
  readUploads: async () => (await chrome.storage.session.get('vtUploads')).vtUploads,
  writeUploads: value => chrome.storage.session.set({ vtUploads: value }),
  invalidKey: job => {
    const keyId = contexts.get(job)?.keyId;
    if (keyId) void store.set({ vtInvalid: keyId });
  },
});

async function submit(context: Context, signal: AbortSignal) {
  const { scope, item } = context;
  const { settings } = await current();
  if (signal.aborted || !permitted(context, settings)) return { state: 'excluded' };
  let bytes: Uint8Array | undefined;
  if (item.kind === 'upload') {
    if (interrupted.has(identity(context))) return { state: 'skipped' };
    if (typeof item.data !== 'string' || item.data.length !== Math.ceil(item.size! / 3) * 4) return { state: 'excluded' };
    bytes = Uint8Array.from(atob(item.data), c => c.charCodeAt(0));
    delete item.data;
    const file = { content: bytes, size: item.size!, filename: item.filename!, mimeType: item.mimeType! };
    if (fileMode(file, settings, scope.complete) !== 'upload' || await sha256(bytes) !== item.value) return { state: 'excluded' };
  }
  const job: Job = { kind: item.kind, value: item.value, bytes, priority: scope.source !== 'list', valid: () => !signal.aborted };
  contexts.set(job, context);
  if (item.kind === 'hash') pendingHashes.add(context);
  try {
    return await queue.submit(job, signal);
  } finally {
    pendingHashes.delete(context);
  }
}

chrome.runtime.onConnect.addListener(port => {
  const sender = port.sender;
  if (port.name !== PORT || !sender || !trusted(sender)) return port.disconnect();
  const controller = new AbortController();
  const seen = new Set<string>();
  const checks = new Map<string, (ok: boolean) => void>();
  let identity: string | undefined;
  port.onDisconnect.addListener(() => {
    controller.abort();
    for (const finish of checks.values()) finish(false);
  });
  const alive = () => new Promise<boolean>(resolve => {
    if (controller.signal.aborted) return resolve(false);
    const id = crypto.randomUUID();
    const timer = setTimeout(() => finish(false), 3000);
    const finish = (ok: boolean) => { clearTimeout(timer); checks.delete(id); resolve(ok); };
    checks.set(id, finish);
    port.postMessage({ check: id });
  });
  port.onMessage.addListener(msg => {
    if (msg?.ping) return;
    if (msg?.check) return checks.get(msg.check)?.(true);
    const scope: Scope = msg?.scope;
    const item: RequestItem = msg?.item;
    if (!matches(sender, scope) || !item || seen.size >= MAX_LINKS + MAX_FILES) return port.disconnect();
    const tag = JSON.stringify(scope);
    identity ??= tag;
    const slot = (item.kind === 'url' ? 'u' : 'f') + item.index;
    if (identity !== tag || seen.has(slot)) return port.disconnect();
    seen.add(slot);
    void submit({ scope, item, sender, alive }, controller.signal).catch(() => ({ state: 'failed' })).then(report => {
      if (!controller.signal.aborted) port.postMessage({ slot, report });
    });
  });
});

chrome.runtime.onMessage.addListener((msg, sender, respond) => {
  if (!trusted(sender)) return;
  if (msg?.type === 'settings/read') {
    void current().then(({ settings }) => respond({ settings }), () => respond({ settings: withDefaults(null) }));
    return true;
  }
  if (msg?.type === 'vt/save' && sender.url === popup) {
    void configure(msg).then(respond, () => respond(false));
    return true;
  }
});

function changed() {
  for (const context of pendingHashes) {
    if (interrupted.size >= 128) interrupted.delete(interrupted.values().next().value!);
    interrupted.add(identity(context));
  }
  queue.reset();
  const notification = { type: 'settings/changed' };
  void chrome.runtime.sendMessage(notification).catch(() => {});
  void chrome.tabs.query({}).then(tabs => {
    for (const tab of tabs) if (tab.id !== undefined) void chrome.tabs.sendMessage(tab.id, notification).catch(() => {});
  });
}
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && Object.keys(changes).some(k => ['vt', 'vtKey', 'settings', 'vtInvalid', 'vtRevision'].includes(k))) changed();
});
chrome.permissions.onRemoved.addListener(permissions => {
  if (permissions.origins?.includes(ORIGIN)) changed();
});
chrome.permissions.onAdded.addListener(permissions => {
  if (permissions.origins?.includes(ORIGIN)) changed();
});
