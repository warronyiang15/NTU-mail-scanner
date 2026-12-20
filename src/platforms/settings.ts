import { DEFAULT_POLICY, type ScanPolicy } from '../core/config';

export interface Settings extends ScanPolicy {
  listScan: boolean;
  openScan: boolean;
}
export type LocalKey = Exclude<keyof Settings, 'vt' | 'llm'>;
export const DEFAULT_SETTINGS: Settings = { listScan: true, openScan: true, ...DEFAULT_POLICY };

export function withDefaults(stored: unknown): Settings {
  const s = (typeof stored === 'object' && stored !== null ? stored : {}) as Record<string, unknown>;
  const bool = (k: LocalKey) => typeof s[k] === 'boolean' ? s[k] : DEFAULT_SETTINGS[k];
  return {
    listScan: bool('listScan'), openScan: bool('openScan'),
    linkScan: bool('linkScan'), attachmentScan: bool('attachmentScan'),
  };
}

export async function loadSettings(): Promise<Settings> {
  try {
    const result = await chrome.runtime.sendMessage({ type: 'settings/read' });
    if (result?.settings) return result.settings;
  } catch { /* The worker may be restarting. Keep local checks available. */ }
  return DEFAULT_SETTINGS;
}

let pendingWrite = Promise.resolve();

export function saveSettings(patch: Partial<Pick<Settings, LocalKey>>): Promise<Settings> {
  const write = pendingWrite.then(async () => {
    const stored = await chrome.storage.local.get('settings');
    const next = withDefaults({ ...withDefaults(stored.settings), ...patch });
    await chrome.storage.local.set({ settings: next });
    return next;
  });
  pendingWrite = write.then(() => {}, () => {});
  return write;
}

export function onSettingsChanged(callback: (settings: Settings) => void): void {
  let sequence = 0;
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id !== chrome.runtime.id || sender.tab || msg?.type !== 'settings/changed') return;
    const current = ++sequence;
    void loadSettings().then(next => { if (sequence === current) callback(next); });
  });
}
