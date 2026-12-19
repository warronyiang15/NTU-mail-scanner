// Content script entry for NTU WebMail (bundled into a single file by vite.content.config.ts)
import { isPreviewRequest, STATUS_REQUEST, type PreviewResponse, type StatusResponse } from '../messages';
import { startScanner } from '../runner';
import { loadSettings, onSettingsChanged, type Settings } from '../settings';
import { ntuWebmailAdapter } from './adapter';
import { createListScanner } from './list-scanner';
import { createNavigationGuard } from './navigation';

const openScanner = startScanner(ntuWebmailAdapter); // the opened mail (preview frame or full view)
const listScanner = createListScanner(); // unread rows on the current page (top frame only)
const navigation = createNavigationGuard();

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
