import type { ListStatus } from './list-status';

/** Messages between the popup and the content scripts */

export const STATUS_REQUEST = 'ntu-mail-scanner/status';

export interface StatusRequest {
  type: typeof STATUS_REQUEST;
}

/** Answer from the WebMail tab's top frame */
export interface StatusResponse {
  /** Which mailbox platform the tab shows */
  platform: 'ntu-webmail';
  /** null when the tab is not showing a message list (e.g. settings page) */
  list: ListStatus | null;
}
