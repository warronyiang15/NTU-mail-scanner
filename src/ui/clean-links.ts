export interface CleanLinkPreview {
  number: number;
  host: string;
  removed: string[];
  review: () => void;
}

export function renderCleanLinks(panel: HTMLElement, entries: CleanLinkPreview[]) {
  const details = document.createElement('details');
  details.className = 'cleanup';
  const summary = document.createElement('summary');
  summary.textContent = `預覽可移除的追蹤參數（${entries.length}）`;
  const note = document.createElement('small');
  note.textContent = '信件內的連結維持原樣。編號依內文連結順序排列，移除參數後網站功能可能改變。';
  const list = document.createElement('ul');
  for (const { number, host, removed, review } of entries) {
    const item = document.createElement('li');
    const domain = document.createElement('bdi');
    domain.textContent = host;
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = '確認移除並前往…';
    button.onclick = review;
    item.append(`#${number} `, domain, ' · 移除 ' + removed.join('、'), button);
    list.append(item);
  }
  details.append(summary, note, list);
  (panel.querySelector('.privacy') ?? panel).append(details);
  return () => {
    for (const button of list.querySelectorAll('button')) button.onclick = null;
    details.remove();
  };
}
