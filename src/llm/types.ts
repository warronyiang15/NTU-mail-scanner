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

export const LLM_REASONS = {
  impersonation: '可能冒用寄件者身分',
  credentials: '可能要求提供密碼或其他敏感資料',
  urgency: '使用催促或威脅施壓',
  payment: '可能誘導付款或匯款',
  attachment: '附件資訊存在可疑跡象',
  destination: '連結網域存在可疑跡象',
  spam: '具有垃圾郵件或詐騙用語特徵',
} as const;

export type LlmReason = keyof typeof LLM_REASONS;
export type WebsiteStatus = 'reported' | 'unconfirmed' | 'unavailable';

export type LlmResult =
  | { state: 'done'; score: number; reasons: LlmReason[]; website?: WebsiteStatus }
  | { state: 'insufficient' | 'disabled' | 'failed' | 'busy' | 'key' | 'quota' | 'rate' | 'overloaded'; website?: WebsiteStatus };

export type LlmReport = LlmResult | { state: 'pending' | 'setup' | 'incomplete'; website?: never };
