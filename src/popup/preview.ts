import type { ListStatus } from '../platforms/list-status';
import { showReports } from '../ui/reputation';
import type { Item } from '../reputation/types';
import type { ResourceInfo } from '../core/parse/html-privacy';
import { attachmentList, disabledText, domainList, htmlWarningBanner, privacySection } from '../ui/render';
import { PREVIEW_REQUEST, type PreviewRequest, type PreviewResponse } from '../platforms/messages';
import { renderLlmReport } from '../llm/client';
import type { LlmReport } from '../llm/types';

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

function resourceList(resources: ResourceInfo[]) {
  const labels = { image: '圖片', srcset: '候選圖片', background: '背景圖' };
  const list = line('ol', '', 'resources');
  list.setAttribute('aria-label', '外部資源明細');
  const entries = resources.map((resource, i) => ({ ...resource, number: i + 1 }));
  entries.sort((a, b) => Number(b.suspected) - Number(a.suspected));
  for (const { number, host, kind, width, height, hidden, suspected, tracking, personal } of entries) {
    const item = line('li', '', suspected ? 'suspected' : '');
    const heading = line('div', '', 'resource-heading');
    heading.append(line('span', `#${number} ${labels[kind]}`));
    if (suspected) heading.append(line('strong', '疑似追蹤像素'));
    item.append(heading, line('bdi', host || '主機名稱過長'));
    if (width !== undefined || height !== undefined) item.append(` · ${width ?? '?'} × ${height ?? '?'} px`);
    if (hidden) item.append(' · 已隱藏');
    if (tracking) item.append(' · 含追蹤特徵');
    if (personal) item.append(' · 可能含個人識別資料');
    list.append(item);
  }
  return list;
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
  let refreshReports = false;
  let pending: 'poll' | 'reload' | undefined;
  let queuedReload = false;
  let refreshLlm = false;
  let pendingLlm: typeof selection;

  function close() {
    if (!selection) return;
    const id = selection.id;
    selection = undefined;
    pending = undefined;
    queuedReload = false;
    refreshReports = false;
    refreshLlm = false;
    pendingLlm = undefined;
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

  function displayReports(items: Item[]) {
    refreshReports = items.some(item => item.state === 'pending' || item.state === 'ask');
    showReports(content, items, () => void requestReports(true));
  }

  async function requestLlmReport() {
    if (!selection || pendingLlm) return;
    const request = selection;
    pendingLlm = request;
    try {
      const result: LlmReport | null = await chrome.tabs.sendMessage(request.tabId,
        { type: 'llm/preview', id: request.id }, { frameId: 0 });
      if (selection !== request) return;
      refreshLlm = result?.state === 'pending';
      if (result) renderLlmReport(content, result);
      else content.querySelector('.llm')?.remove();
    } catch {
      if (selection === request) {
        refreshLlm = false;
        renderLlmReport(content, { state: 'failed' });
      }
    } finally {
      if (pendingLlm === request) pendingLlm = undefined;
    }
  }

  async function requestReports(reload: boolean) {
    if (!selection) return;
    if (pending) {
      if (reload && pending === 'poll') queuedReload = true;
      return;
    }
    const request = selection;
    pending = reload ? 'reload' : 'poll';
    try {
      const type = reload ? 'vt/refresh' : 'vt/preview';
      const items = await chrome.tabs.sendMessage(request.tabId, { type, id: request.id }, { frameId: 0 });
      if (selection !== request) return;
      if (!Array.isArray(items) || !items.length) return close();
      displayReports(items);
    } catch {
      if (selection === request) {
        refreshReports = false;
        content.querySelector('.reputation')?.replaceChildren(line('p', errors.unavailable, 'error'));
      }
    } finally {
      if (request === selection) {
        pending = undefined;
        if (queuedReload) {
          queuedReload = false;
          void requestReports(true);
        }
      }
    }
  }

  function render(response: PreviewResponse) {
    content.replaceChildren();
    if (!response.ok) {
      content.append(line('p', errors[response.error], 'error'));
      return;
    }
    const { preview, warnings } = response;
    if (response.reports) displayReports(response.reports);
    if (response.llm) {
      refreshLlm = response.llm.state === 'pending';
      renderLlmReport(content, response.llm);
    }
    if (response.htmlWarning) content.prepend(htmlWarningBanner(response.htmlWarning));
    if (preview.disabled?.length) content.append(line('p', disabledText(preview.disabled), 'notice'));
    if (preview.partial) content.append(line('p', '內容不完整，可能缺少部分內文、連結或附件。', 'notice'));
    if (preview.truncated) content.append(line('p', '預覽已省略超出長度或數量限制的內容。', 'muted small'));
    for (const warning of warnings) content.append(line('p', warning, 'notice'));
    if (preview.domains?.length) content.append(domainList(preview.domains));
    if (preview.filenames.length) {
      content.append(line('h2', '附件名稱'),
        attachmentList(preview.filenames, preview.attachmentNotes ?? [], preview.attachmentSuffixes ?? [], preview.archiveEntries));
    }
    if (response.privacy?.length) {
      const resources = response.resources;
      const section = privacySection(resources?.length ? response.privacy.map(s => s.category === 'link' ? s : { title: s.title }) : response.privacy);
      if (resources?.length) section.insertBefore(resourceList(resources), section.lastElementChild);
      content.append(section);
    }
    content.append(line('h2', preview.mimeConflict ? '純文字版本' : '純文字摘錄'),
      line('div', preview.text || '（無可預覽的文字）', 'excerpt'));
    if (preview.alternateText !== undefined) {
      content.append(line('h2', preview.mimeConflict ? 'HTML 版本（純文字摘錄）' : 'HTML 轉文字摘錄'),
        line('div', preview.alternateText || '（無可預覽的文字）', 'excerpt'));
    }
    if (preview.hosts.length) {
      const ul = document.createElement('ul');
      ul.append(...preview.hosts.map(item => line('li', item)));
      content.append(line('h2', '連結網域'), ul);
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
    if (selection?.tabId === tabId && refreshReports) void requestReports(false);
    if (selection?.tabId === tabId && refreshLlm) void requestLlmReport();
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
        if (entry.vt) button.append(line('span', entry.vt === 'flagged' ? 'VT ⚠' : entry.vt === 'ask' ? '確認網域'
          : entry.vt === 'pending' ? 'VT…' : entry.vt === 'hourly-limit' ? 'VT 達上限' : 'VT?',
          'chip ' + (entry.vt === 'flagged' ? 'danger' : 'caution')));
        if (entry.privacy) {
          button.append(line('span', entry.privacy === 'pixel' ? '疑似追蹤像素' : entry.privacy === 'link' ? '連結隱私' : '外部資源', 'privacy-tag small'));
        }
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
