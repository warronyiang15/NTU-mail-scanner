// Content script entry for NTU WebMail (bundled into a single file by vite.content.config.ts)
import { STATUS_REQUEST, type StatusResponse } from '../messages';
import { startScanner } from '../runner';
import { loadSettings, onSettingsChanged, type Settings } from '../settings';
import { ntuWebmailAdapter } from './adapter';
import { createListScanner } from './list-scanner';

const openScanner = startScanner(ntuWebmailAdapter); // the opened mail (preview frame or full view)
const listScanner = createListScanner(); // every mail in the message list (top frame only)

function apply(settings: Settings): void {
  openScanner.setEnabled(settings.openScan);
  listScanner?.setEnabled(settings.listScan);
}

void loadSettings().then(apply);
onSettingsChanged(apply);

// The popup asks the top frame for the list status.
if (listScanner) {
  chrome.runtime.onMessage.addListener((msg: unknown, _sender, sendResponse) => {
    if ((msg as { type?: unknown } | null)?.type !== STATUS_REQUEST) return;
    const res: StatusResponse = { platform: 'ntu-webmail', list: listScanner.status() };
    sendResponse(res);
  });
}
