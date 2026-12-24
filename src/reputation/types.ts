export interface Report {
  state: 'ask' | 'pending' | 'disabled' | 'excluded' | 'skipped' | 'failed' | 'missing' | 'stale' | 'flagged' | 'clear' | 'unknown';
  reason?: string;
  assessed?: number;
  malicious?: number;
  suspicious?: number;
  total?: number;
  date?: number;
  checkedAt?: number;
  resetAt?: number;
}

export type Mode = 'url' | 'hash' | 'upload';
export type Source = 'list' | 'open' | 'manual';

export interface Options {
  urlMode?: 'ask' | 'always';
  hashExtensions?: string[];
  hourlyLimit?: number;
  enabled: boolean;
  urls: boolean;
  hashes: boolean;
  uploads: boolean;
  extensions: string[];
}

export interface Policy extends Options {
  revision: string;
  ready: boolean;
  setup?: 'permission' | 'key' | 'invalid' | 'configured';
}

export interface Item extends Report {
  choiceKey?: string;
  index: number;
  label: string;
  mode: Mode;
}

export const flagged = (item: Report) => item.state === 'flagged' || !!item.malicious || !!item.suspicious;
export const ORIGIN = 'https://www.virustotal.com/*';
export const PORT = 'reputation-v1';
export const DEFAULT_HOURLY_LIMIT = 20;
export const MAX_HOURLY_LIMIT = 240;
export const HOURLY_LIMIT_REASON = 'hourly-limit';
export const OFF: Options = {
  enabled: false, urls: false, hashes: false, uploads: false, extensions: [], hourlyLimit: DEFAULT_HOURLY_LIMIT,
};

export interface RequestItem {
  refresh?: boolean;
  index: number;
  kind: Mode;
  value: string;
  filename?: string;
  mimeType?: string;
  data?: string;
  size?: number;
}

export interface Scope {
  fingerprint?: string;
  source: Source;
  id: string;
  revision: string;
  complete: boolean;
}
