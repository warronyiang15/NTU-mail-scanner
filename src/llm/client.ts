import type { ScanPolicy } from '../core/config';
import type { Analysis } from '../core/engine';
import type { MailWithHtml } from '../core/parse/html';
import { collectEvidence } from './evidence';
import { LLM_REASONS, type LlmReport, type WebsiteStatus } from './types';

const statuses = {
  disabled: 'OpenAI 檢查未執行。',
  insufficient: '可用資料不足，無法給分。',
  failed: '未取得 AI 結果。',
  busy: '擴充功能正在處理其他信件，請稍後重試。',
  quota: 'OpenAI API 點數或使用額度已用盡。請檢查 API 帳單及用量上限。',
  rate: 'OpenAI API 請求過於頻繁，請稍後重試。',
  overloaded: 'OpenAI 模型暫時忙碌，請稍後重試。',
  key: 'API 金鑰無效或無權使用模型。',
  pending: '分析中…',
  setup: '請確認金鑰與連線授權。',
  incomplete: '需要完整的原始信件。',
} as const;

const websiteStatuses: Record<WebsiteStatus, string> = {
  reported: 'AI 在公開來源找到可能的風險紀錄。',
  unconfirmed: '公開來源未確認有風險紀錄。',
  unavailable: '未能完成公開網站查詢。',
};

export async function requestLlmScore(mail: MailWithHtml, analysis: Analysis, policy: ScanPolicy,
  id: string, source: 'open' | 'list' | 'manual' = 'open'): Promise<LlmReport> {
  const llm = policy.llm;
  if (!llm?.enabled || (source === 'list' && !llm.unread)) return { state: 'disabled' };
  if (!llm.ready) return { state: 'setup' };
  if (mail.source !== 'eml' || mail.sourceCapped) return { state: 'incomplete' };
  const evidence = collectEvidence(mail, analysis, llm, policy);
  if (!Object.keys(evidence).length) return { state: 'insufficient' };
  try {
    return await chrome.runtime.sendMessage({ type: 'llm/score', id, source, revision: llm.revision, evidence }) ?? { state: 'failed' };
  } catch {
    return { state: 'failed' };
  }
}

export function renderLlmReport(panel: HTMLElement, result: LlmReport) {
  const card = document.createElement('section');
  card.className = 'llm';
  const title = document.createElement('strong');
  title.textContent = 'OpenAI 檢查 · 獨立評分';
  const detail = document.createElement('div');
  detail.setAttribute('role', 'status');
  detail.textContent = result.state === 'done'
    ? [result.score + '/10', ...result.reasons.map(reason => LLM_REASONS[reason])].join(' · ')
    : statuses[result.state];
  card.append(title, detail);
  if (result.website) {
    const lookup = document.createElement('small');
    lookup.textContent = websiteStatuses[result.website];
    card.append(lookup);
  }
  const existing = panel.querySelector('.llm');
  if (existing) existing.replaceWith(card);
  else panel.append(card);
}

export function showLlmScore(panel: HTMLElement, mail: MailWithHtml, analysis: Analysis, policy: ScanPolicy,
  id: string, valid: () => boolean, source: 'open' | 'manual' = 'open'): void {
  if (!policy.llm?.enabled || !valid()) return;
  renderLlmReport(panel, { state: 'pending' });
  void requestLlmScore(mail, analysis, policy, id, source).then(result => {
    if (valid()) renderLlmReport(panel, result);
  });
}
