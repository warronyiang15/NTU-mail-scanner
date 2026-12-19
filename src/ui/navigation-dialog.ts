export interface NavigationNotice {
  action: 'confirm' | 'block' | 'invalid';
  scheme: string;
  host: string;
  reason: string;
  reference?: string;
  displayedHost?: string;
  redirectHost?: string;
}

const STYLE = `
  :host { all: initial; }
  dialog { width: min(352px, calc(100vw - 32px)); box-sizing: border-box; padding: 20px;
    border: 0; border-radius: 12px; color: #1f2328; background: white;
    font: 14px/1.55 system-ui, "Noto Sans TC", sans-serif; box-shadow: 0 8px 32px #0003; }
  dialog::backdrop { background: #14243470; }
  header { color: #57606a; font-size: 12px; font-weight: 600; }
  h2 { font-size: 18px; margin: 4px 0 10px; }
  p { margin: 10px 0 18px; }
  .target { background: #f2f5f8; padding: 8px 10px; border-radius: 6px; overflow-wrap: anywhere; }
  strong { color: #874b00; font-size: 13px; margin-right: 8px; }
  footer { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 10px; }
  button { color: #1f2328; border: 1px solid #c6ccd3; border-radius: 6px; background: white;
    font: inherit; padding: 6px 14px; cursor: pointer; }
  button:first-child { background: #0b5cad; color: white; border-color: #0b5cad; }
  button:focus-visible { outline: 2px solid #0b5cad; outline-offset: 2px; }
`;

export function showNavigationDialog(notice: NavigationNotice, respond: (approved: boolean) => void) {
  const host = document.createElement('div');
  host.setAttribute('data-ntu-navigation', '');
  const root = host.attachShadow({ mode: 'closed' });
  const style = document.createElement('style');
  style.textContent = STYLE;
  const dialog = document.createElement('dialog');
  dialog.lang = 'zh-Hant';
  dialog.setAttribute('aria-labelledby', 'title');
  dialog.setAttribute('aria-describedby', 'target reason');
  const brand = document.createElement('header');
  brand.textContent = 'NTU Mail Scanner';
  const title = document.createElement('h2');
  title.id = 'title';
  const app = notice.action === 'confirm' && !['http', 'https'].includes(notice.scheme);
  title.textContent = notice.action !== 'confirm' ? '已封鎖連結' : app ? '要開啟外部應用程式嗎？'
    : notice.scheme === 'https' || notice.reference ? '要前往這個網域嗎？' : '要前往未加密的網站嗎？';
  const target = document.createElement('div');
  target.id = 'target';
  target.className = 'target';
  const scheme = document.createElement('strong');
  scheme.textContent = notice.scheme.length > 40 ? '未知協定' : notice.scheme || '未知協定';
  const domain = document.createElement('bdi');
  domain.textContent = notice.host;
  target.append(scheme, domain);
  for (const [label, value] of [
    ['外觀相似的網域', notice.reference],
    ['連結顯示的網域', notice.displayedHost],
    ['可能轉址的網域', notice.redirectHost],
  ]) {
    if (!value) continue;
    const detail = document.createElement('bdi');
    detail.textContent = value;
    target.append(document.createElement('br'), label + '　', detail);
  }
  const reason = document.createElement('p');
  reason.id = 'reason';
  reason.textContent = notice.reason;
  const actions = document.createElement('footer');
  const cancel = document.createElement('button');
  cancel.textContent = '取消';
  cancel.autofocus = true;
  cancel.onclick = () => respond(false);
  actions.append(cancel);
  if (notice.action === 'confirm') {
    const proceed = document.createElement('button');
    proceed.textContent = app ? '開啟外部應用程式' : '仍要前往';
    proceed.onclick = event => {
      if (event.isTrusted && dialog.open && host.isConnected) respond(true);
    };
    actions.append(proceed);
  }
  dialog.oncancel = event => {
    event.preventDefault();
    respond(false);
  };
  dialog.append(brand, title, target, reason, actions);
  root.append(style, dialog);
  document.body.append(host);
  try {
    dialog.showModal();
  } catch (error) {
    host.remove();
    throw error;
  }
  return () => {
    dialog.close();
    host.remove();
  };
}
