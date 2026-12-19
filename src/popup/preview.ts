import type { ListStatus } from '../platforms/list-status';
import { PREVIEW_REQUEST, type PreviewRequest, type PreviewResponse } from '../platforms/messages';

type Entry = ListStatus['previews'][number];

const errors = {
  unavailable: '目前無法預覽此信件。',
  stale: '信件狀態已變更，請回到列表重新選取。',
  failed: '無法讀取信件，請稍後再試。',
};

function line(tag: string, text: string, cls = ''): HTMLElement {
  const node = document.createElement(tag);
  node.textContent = text;
  node.className = cls;
  return node;
}

/** The reader and its trigger buttons live outside the frequently replaced status area. */
export function bindPreviews() {
  const dashboard = document.querySelector<HTMLElement>('#dashboard')!;
  const section = document.querySelector<HTMLElement>('#previews')!;
  const list = document.querySelector<HTMLElement>('#preview-list')!;
  const reader = document.querySelector<HTMLElement>('#reader')!;
  const subject = document.querySelector<HTMLElement>('#reader-subject')!;
  const content = document.querySelector<HTMLElement>('#reader-content')!;
  const back = document.querySelector<HTMLButtonElement>('#reader-back')!;
  let selection: { tabId: number; id: string } | undefined;
  let listKey = '';

  function close() {
    if (!selection) return;
    const id = selection.id;
    selection = undefined;
    reader.hidden = true;
    subject.textContent = '';
    content.replaceChildren();
    dashboard.hidden = false;
    const trigger = [...list.querySelectorAll('button')].find(button => button.dataset.id === id);
    (trigger ?? dashboard).focus();
  }

  back.addEventListener('click', close);
  document.addEventListener('keydown', event => {
    if (selection && event.key === 'Escape') {
      event.preventDefault();
      close();
    }
  });

  function render(response: PreviewResponse) {
    content.replaceChildren();
    if (!response.ok) {
      content.append(line('p', errors[response.error], 'error'));
      return;
    }
    const { preview, warnings } = response;
    if (preview.partial) content.append(line('p', '內容不完整，可能缺少部分內文、連結或附件。', 'notice'));
    if (preview.truncated) content.append(line('p', '預覽已省略超出長度或數量限制的內容。', 'muted small'));
    for (const warning of warnings) content.append(line('p', warning, 'notice'));
    content.append(line('h2', '純文字摘錄'), line('div', preview.text || '（無可預覽的文字）', 'excerpt'));
    if (preview.alternateText) {
      content.append(line('h2', 'HTML 轉文字摘錄'), line('div', preview.alternateText, 'excerpt'));
    }
    for (const [title, items] of [['連結網域', preview.hosts], ['附件名稱', preview.filenames]] as const) {
      if (items.length) {
        const ul = document.createElement('ul');
        ul.append(...items.map(item => line('li', item)));
        content.append(line('h2', title), ul);
      }
    }
  }

  async function open(tabId: number, entry: Entry) {
    const request = { tabId, id: entry.id };
    selection = request;
    dashboard.hidden = true;
    reader.hidden = false;
    subject.textContent = entry.subject || '（無主旨）';
    content.textContent = '讀取中…';
    back.focus();
    try {
      const msg: PreviewRequest = { type: PREVIEW_REQUEST, id: entry.id };
      const response: PreviewResponse | undefined = await chrome.tabs.sendMessage(tabId, msg, { frameId: 0 });
      if (selection !== request) return;
      const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (selection !== request) return;
      if (active?.id !== tabId) return close();
      render(response ?? { ok: false, error: 'unavailable' });
    } catch {
      if (selection === request) render({ ok: false, error: 'unavailable' });
    }
  }

  return (tabId: number | undefined, status: ListStatus | null) => {
    const entries = status?.enabled && !status.unreadUnknown ? status.previews ?? [] : [];
    const key = JSON.stringify([tabId, entries]);
    if (key === listKey) return;
    listKey = key;
    section.hidden = !entries.length;
    const focused = list.querySelector<HTMLButtonElement>('button:focus')?.dataset.id;
    list.replaceChildren();
    if (tabId !== undefined) {
      const labels = { safe: '低分', caution: '注意', danger: '危險' };
      for (const entry of entries) {
        const button = document.createElement('button');
        button.dataset.id = entry.id;
        button.title = entry.subject || '（無主旨）';
        button.append(line('span', labels[entry.level], 'chip ' + entry.level),
          line('span', button.title, 'subject'));
        if (entry.partial) button.append(line('span', '部分', 'muted small'));
        button.append(line('span', '預覽', 'action'));
        button.addEventListener('click', () => void open(tabId, entry));
        list.append(button);
        if (focused === entry.id) button.focus();
      }
    }
    if (selection && (selection.tabId !== tabId || !entries.some(e => e.id === selection?.id))) close();
  };
}
