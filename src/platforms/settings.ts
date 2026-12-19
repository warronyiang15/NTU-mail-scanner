import { DEFAULT_POLICY, type ScanPolicy } from '../core/config';

/**
 * User settings, stored with chrome.storage.local and shared by the popup and content scripts.
 * Content scripts listen for changes, so a toggle in the popup applies to open WebMail tabs at once.
 */
export interface Settings extends ScanPolicy {
  /** Pre-scan unread messages listed on the current page and show score badges. */
  listScan: boolean;
  /** Show the full result panel when a mail is opened */
  openScan: boolean;
}

export const DEFAULT_SETTINGS: Settings = { listScan: true, openScan: true, ...DEFAULT_POLICY };

const STORAGE_KEY = 'settings';

/** Fill in defaults for missing or malformed stored values (e.g. after an update adds a setting). */
export function withDefaults(stored: unknown): Settings {
  const s = (typeof stored === 'object' && stored !== null ? stored : {}) as Record<string, unknown>;
  const bool = (k: keyof Settings) => (typeof s[k] === 'boolean' ? (s[k] as boolean) : DEFAULT_SETTINGS[k]);
  return {
    listScan: bool('listScan'), openScan: bool('openScan'),
    linkScan: bool('linkScan'), attachmentScan: bool('attachmentScan'),
  };
}

export async function loadSettings(): Promise<Settings> {
  const stored = await chrome.storage.local.get(STORAGE_KEY);
  return withDefaults(stored[STORAGE_KEY]);
}

let pendingWrite = Promise.resolve();

export function saveSettings(patch: Partial<Settings>): Promise<Settings> {
  const write = pendingWrite.then(async () => {
    const next = { ...(await loadSettings()), ...patch };
    await chrome.storage.local.set({ [STORAGE_KEY]: next });
    return next;
  });
  pendingWrite = write.then(() => {}, () => {});
  return write;
}

export function onSettingsChanged(callback: (settings: Settings) => void): void {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes[STORAGE_KEY]) callback(withDefaults(changes[STORAGE_KEY].newValue));
  });
}
