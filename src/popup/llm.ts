import { LLM_OPTIONS, LLM_ORIGIN, type LlmOptions } from '../llm/types';
import { loadSettings, type Settings } from '../platforms/settings';

export function bindLlm(apply: (settings: Settings) => void) {
  const inputs = (Object.keys(LLM_OPTIONS) as Array<keyof LlmOptions>).map(name =>
    [name, document.querySelector<HTMLInputElement>('#llm-' + name)!] as const);
  const key = document.querySelector<HTMLInputElement>('#llm-key')!;
  const status = document.querySelector('#llm-status')!;
  const feedback = document.querySelector('#llm-feedback')!;
  const save = document.querySelector<HTMLButtonElement>('#llm-save')!;
  const forget = document.querySelector<HTMLButtonElement>('#llm-forget')!;
  const text = document.querySelector<HTMLInputElement>('#llm-attachmentText')!;
  const attachments = document.querySelector<HTMLInputElement>('#llm-attachments')!;
  let settings: Settings['llm'];
  let saving = false;

  function updateTextAllowed() {
    text.disabled = !attachments.checked;
    if (text.disabled) text.checked = false;
  }
  attachments.addEventListener('change', updateTextAllowed);

  async function update(remove: boolean) {
    if (saving) return;
    const options = Object.fromEntries(inputs.map(([name, input]) => [name, input.checked])) as LlmOptions;
    const secret = key.value.trim();
    if (!remove && options.enabled && !(options.body || options.sender || options.attachments || options.websites)) {
      feedback.textContent = '請先選擇可以傳送的資料。';
      return;
    }
    if (!remove && options.enabled && !settings?.configured && !secret) {
      feedback.textContent = '請先輸入個人的 OpenAI API 金鑰。';
      return;
    }
    saving = save.disabled = forget.disabled = true;
    try {
      if (!remove && options.enabled && !await chrome.permissions.request({ origins: [LLM_ORIGIN] })) {
        feedback.textContent = '尚未授權連線至 OpenAI。';
        return;
      }
      const ok = await chrome.runtime.sendMessage(remove ? { type: 'llm/save', forget: true } :
        { type: 'llm/save', options, ...(secret ? { key: secret } : {}) });
      if (ok !== true) {
        feedback.textContent = '無法儲存。請確認金鑰格式或授權設定。';
        return;
      }
      key.value = '';
      feedback.textContent = remove ? '已停用並移除金鑰。' : '已儲存。';
      saving = false;
      apply(await loadSettings());
    } catch {
      feedback.textContent = '無法儲存 OpenAI 檢查設定。';
    } finally {
      saving = save.disabled = forget.disabled = false;
    }
  }

  save.onclick = () => void update(false);
  forget.onclick = () => void update(true);
  return (next: Settings) => {
    settings = next.llm;
    status.textContent = settings?.ready ? '已啟用' : settings?.enabled ? '需金鑰或連線授權' : '已停用';
    if (saving) return;
    for (const [name, input] of inputs) input.checked = settings?.[name] ?? false;
    key.placeholder = settings?.configured ? '已記住金鑰，留空沿用' : '輸入個人 OpenAI API 金鑰';
    updateTextAllowed();
  };
}
