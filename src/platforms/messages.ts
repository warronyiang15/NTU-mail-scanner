import type { PreviewContent } from '../core/preview';
import type { ResourceInfo } from '../core/parse/html-privacy';
import type { Signal } from '../core/types';
import type { ListStatus } from './list-status';
import type { Item } from '../reputation/types';
import type { LlmReport } from '../llm/types';

/** Messages between the popup and the content scripts */

export const STATUS_REQUEST = 'ntu-mail-scanner/status';
export const PREVIEW_REQUEST = 'ntu-mail-scanner/preview';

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

export interface PreviewRequest {
  type: typeof PREVIEW_REQUEST;
  id: string;
}

export type PreviewResponse =
  | {
    ok: true;
    preview: PreviewContent;
    warnings: string[];
    htmlWarning?: Pick<Signal, 'title' | 'points' | 'evidence'>;
    privacy?: Pick<Signal, 'title' | 'evidence' | 'category'>[];
    resources?: ResourceInfo[];
    reports?: Item[];
    llm?: LlmReport;
  }
  | { ok: false; error: 'unavailable' | 'stale' | 'failed' };

export function isPreviewRequest(msg: unknown): msg is PreviewRequest {
  if (typeof msg !== 'object' || msg === null || Object.keys(msg).length !== 2) return false;
  const { type, id } = msg as Partial<PreviewRequest>;
  return type === PREVIEW_REQUEST && typeof id === 'string' && /^[\w-]{1,64}$/.test(id);
}
