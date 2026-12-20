import { withDefaults } from '../platforms/settings';
import { sha256 } from '../reputation/policy';
import { filterEvidence } from './evidence';
import { scoreWithOpenAi } from './openai';
import { LLM_OPTIONS, LLM_ORIGIN, LLM_REASONS, type LlmOptions, type LlmPolicy, type LlmResult } from './types';

const CACHE_LIMIT = 2048;
const CACHE_MS = 30 * 24 * 60 * 60 * 1000;
const KEY = /^sk-[A-Za-z0-9_-]{12,500}$/;

function optionsFrom(value: unknown): LlmOptions | undefined {
  if (!value || typeof value !== 'object') return;
  const input = value as Record<string, unknown>;
  const keys = Object.keys(LLM_OPTIONS) as Array<keyof LlmOptions>;
  if (keys.some(key => typeof input[key] !== 'boolean' && !(key === 'unread' && input[key] === undefined))) return;
  const options = Object.fromEntries(keys.map(key => [key, input[key] ?? LLM_OPTIONS[key]])) as LlmOptions;
  if (!options.attachments) options.attachmentText = false;
  return options;
}

const hasEvidenceOption = (options: LlmOptions) => options.body || options.sender || options.attachments || options.websites;

type CachedReport = { result: LlmResult; expires: number };

function validReport(entry: CachedReport | undefined, now: number) {
  if (!entry || !Number.isFinite(entry.expires) || entry.expires <= now || entry.expires > now + CACHE_MS) return false;
  const result = entry.result;
  if (!result || (result.website !== undefined && !['reported', 'unconfirmed'].includes(result.website))) return false;
  return result.state === 'insufficient' || (result.state === 'done' && Number.isInteger(result.score) &&
    result.score >= 0 && result.score <= 10 && Array.isArray(result.reasons) && result.reasons.length <= 7 &&
    result.reasons.every(reason => typeof reason === 'string' && Object.hasOwn(LLM_REASONS, reason)));
}

export function createLlmWorker(store: chrome.storage.StorageArea, restricted: Promise<boolean>) {
  const pending = new Map<string, Promise<LlmResult>>();
  let controller = new AbortController();
  let writes = Promise.resolve();
  let reportWrites = Promise.resolve();
  let saving = false;
  const access = () => chrome.permissions.contains({ origins: [LLM_ORIGIN] });

  function reset() {
    controller.abort();
    controller = new AbortController();
    pending.clear();
  }

  async function reports(): Promise<Record<string, CachedReport>> {
    const { llmReports } = await store.get('llmReports');
    return llmReports && typeof llmReports === 'object' && !Array.isArray(llmReports) ? llmReports as Record<string, CachedReport> : {};
  }

  function remember(id: string, result: LlmResult, signal: AbortSignal) {
    const write = reportWrites.then(async () => {
      if (signal.aborted) return;
      const saved = await reports();
      if (signal.aborted) return;
      const now = Date.now();
      const entry = { result, expires: now + CACHE_MS };
      if (!validReport(entry, now)) return;
      delete saved[id];
      const retained = Object.entries(saved).filter(([, report]) => validReport(report, now)).slice(1 - CACHE_LIMIT);
      await store.set({ llmReports: Object.fromEntries([...retained, [id, entry]]) });
    });
    reportWrites = write.catch(() => {});
    return reportWrites;
  }

  async function read() {
    const saved = await restricted ? await store.get(['llmOptions', 'llmRevision', 'llmKey', 'settings']) : {};
    const options = optionsFrom(saved.llmOptions) ?? LLM_OPTIONS;
    const key = typeof saved.llmKey === 'string' && KEY.test(saved.llmKey) ? saved.llmKey : '';
    const local = withDefaults(saved.settings);
    const ready = !!key && options.enabled && hasEvidenceOption(options) && await access();
    const policy: LlmPolicy = { ...options, configured: !!key, ready,
      revision: typeof saved.llmRevision === 'string' ? saved.llmRevision : 'off' };
    return { policy, key, local };
  }

  async function saveNow(message: { options?: unknown; key?: unknown; forget?: boolean }) {
    if (!await restricted) return false;
    if (message.forget === true) {
      reset();
      await reportWrites;
      await store.remove(['llmOptions', 'llmRevision', 'llmKey', 'llmReports']);
      await chrome.permissions.remove({ origins: [LLM_ORIGIN] });
      return true;
    }
    const options = optionsFrom(message.options);
    const key = message.key;
    if (!options || (key !== undefined && (typeof key !== 'string' || !KEY.test(key)))) return false;
    const prior = await read();
    if (options.enabled && (!(key || prior.key) || !hasEvidenceOption(options) || !await access())) return false;
    reset();
    if (key && key !== prior.key) {
      await reportWrites;
      await store.remove('llmReports');
    }
    await store.set({ llmOptions: options, llmRevision: crypto.randomUUID(), ...(key ? { llmKey: key } : {}) });
    return true;
  }

  return {
    async settings() { return (await read()).policy; },
    reset,
    save(message: Parameters<typeof saveNow>[0]) {
      const write = writes.then(async () => {
        saving = true;
        try {
          return await saveNow(message);
        } finally {
          saving = false;
        }
      });
      writes = write.then(() => {}, () => {});
      return write;
    },
    async score(message: { revision?: unknown; evidence?: unknown }, source: 'open' | 'list' | 'manual'): Promise<LlmResult> {
      if (saving) await writes;
      const signal = controller.signal;
      const { policy, key, local } = await read();
      if (saving || signal.aborted || !policy.ready || message.revision !== policy.revision ||
          (source === 'open' && !local.openScan) || (source === 'list' && (!local.listScan || !policy.unread))) {
        return { state: 'disabled' };
      }
      const evidence = filterEvidence(message.evidence, policy, local);
      if (!Object.keys(evidence).length) return { state: 'insufficient' };
      const { body, sender, attachments, attachmentText, websites } = policy;
      const id = await sha256(new TextEncoder().encode(JSON.stringify([
        'llm-v1', key, body, sender, attachments, attachmentText, websites, local.linkScan, local.attachmentScan, evidence,
      ])));
      const cached = (await reports().catch((): Record<string, CachedReport> => ({})))[id];
      if (saving || signal.aborted) return { state: 'disabled' };
      if (cached && validReport(cached, Date.now())) return cached.result;
      const active = pending.get(id);
      if (active) return active;
      if (pending.size >= 2) return { state: 'busy' };
      const run = scoreWithOpenAi(key, evidence, signal).catch((): LlmResult =>
        ({ state: signal.aborted ? 'disabled' : 'failed' })).then(async (result): Promise<LlmResult> => {
        if (result.state === 'done' || result.state === 'insufficient') await remember(id, result, signal);
        return signal.aborted ? { state: 'disabled' } : result;
      });
      pending.set(id, run);
      try {
        return await run;
      } finally {
        if (pending.get(id) === run) pending.delete(id);
      }
    },
  };
}
