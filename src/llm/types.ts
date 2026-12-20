export const LLM_ORIGIN = 'https://api.openai.com/*';

export const LLM_OPTIONS = {
  enabled: false,
  unread: false,
  body: false,
  sender: false,
  attachments: false,
  attachmentText: false,
  websites: false,
} as const satisfies Record<string, boolean>;

export type LlmOptions = Record<keyof typeof LLM_OPTIONS, boolean>;

export interface LlmPolicy extends LlmOptions {
  configured: boolean;
  ready: boolean;
  revision: string;
}

export function validLlmReasons(value: unknown): value is string[] {
  return Array.isArray(value) && value.length <= 3 && value.every(reason =>
    typeof reason === 'string' && !!reason.trim() && reason.length <= 64 &&
    !/[\p{Bidi_Control}\p{Cc}\u2028\u2029]/u.test(reason));
}

export type WebsiteStatus = 'reported' | 'unconfirmed' | 'unavailable';

export type LlmResult =
  | { state: 'done'; score: number; reasons: string[]; website?: WebsiteStatus }
  | { state: 'insufficient' | 'disabled' | 'failed' | 'busy' | 'key' | 'quota' | 'rate' | 'overloaded'; website?: WebsiteStatus };

export type LlmReport = LlmResult | { state: 'pending' | 'setup' | 'incomplete'; website?: never };
