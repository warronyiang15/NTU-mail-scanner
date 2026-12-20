// Content script entry for NTU WebMail (bundled into a single file by vite.content.config.ts)
import { isPreviewRequest, STATUS_REQUEST, type PreviewResponse, type StatusResponse } from '../messages';
import { startScanner } from '../runner';
import { loadSettings, onSettingsChanged, type Settings } from '../settings';
import { ntuWebmailAdapter } from './adapter';
import { createListScanner } from './list-scanner';
import { createNavigationGuard } from './navigation';

const navigation = createNavigationGuard();
const openScanner = startScanner(ntuWebmailAdapter, navigation);
const listScanner = createListScanner(); // unread rows on the current page (top frame only)

function apply(settings: Settings): void {
  navigation.setEnabled(settings.openScan && settings.linkScan);
  openScanner.setEnabled(settings.openScan, settings);
  listScanner?.setEnabled(settings.listScan, settings);
}

let settingsChanged = false;
onSettingsChanged((settings) => {
  settingsChanged = true;
  apply(settings);
});
void loadSettings().then((settings) => {
  if (!settingsChanged) apply(settings);
});

// The popup asks the top frame for list status or an explicitly selected preview.
if (listScanner) {
  chrome.runtime.onMessage.addListener((msg: unknown, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id) return;
    if (msg && typeof msg === 'object' && 'type' in msg && msg.type === 'llm/preview' &&
        'id' in msg && typeof msg.id === 'string' && msg.id.length === 36 &&
        sender.url === chrome.runtime.getURL('popup/popup.html')) {
      sendResponse(listScanner.llmReport(msg.id) ?? null);
      return;
    }
    if (msg && typeof msg === 'object' && 'type' in msg && (msg.type === 'vt/preview' || msg.type === 'vt/refresh') &&
        'id' in msg && typeof msg.id === 'string' && msg.id.length === 36) {
      const reload = msg.type === 'vt/refresh';
      if (reload && sender.url !== chrome.runtime.getURL('popup/popup.html')) return;
      sendResponse(listScanner.reports(msg.id, reload));
      return;
    }
    if ((msg as { type?: unknown } | null)?.type === STATUS_REQUEST) {
      const res: StatusResponse = { platform: 'ntu-webmail', list: listScanner.status() };
      sendResponse(res);
      return;
    }
    if (!isPreviewRequest(msg)) return;
    const failed: PreviewResponse = { ok: false, error: 'failed' };
    void listScanner.preview(msg.id).then(sendResponse, () => sendResponse(failed));
    return true;
  });
}
