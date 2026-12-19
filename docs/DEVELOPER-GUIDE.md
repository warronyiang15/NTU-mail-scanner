# 開發指南

設計上還沒定案的問題（分數範圍、門檻等）寫在 [SPEC.md](SPEC.md)。

---

## 1. 快速開始

需要 Node.js 22 以上。

```bash
npm install          # first time only
npm test             # run all tests (no browser needed)
npm run test:watch   # re-run tests on file changes
npm run typecheck    # type check
npm run build        # build into dist/
```

**在 Chrome 試用：** `npm run build` → 打開 `chrome://extensions` → 開啟右上角「開發人員模式」→「載入未封裝項目」→ 選 `dist/` 資料夾 → 點工具列的圖示，在最下方「手動檢查 .eml 檔」上傳 `tests/fixtures/` 裡的 .eml 檔試試看。改完程式要重新 build，再到 `chrome://extensions` 按重新整理。

**在 NTU WebMail 試用：** 載入 extension 後登入 [NTU WebMail](https://wmail1.cc.ntu.edu.tw/rc/)，收件匣每封信的主旨前面會出現分數標記（滑鼠移上去看理由）；點開一封信，信件標頭下方會出現完整的結果面板。想看 scanner 讀到了什麼：在信件內容上按右鍵 →「檢查」→「Console」，找 `[ntu-mail-scanner]` 開頭的訊息（信件在 iframe 裡，Console 左上角的下拉選單要切到 `messagecontframe`）。

---

## 2. 資料怎麼流動

```
 原始信 (.eml)                       網頁畫面（拿不到原始信時的備案）
      │                                     │
      ▼                                     ▼
 parse/mime.ts ──────►  ParsedMail  ◄────── platforms/ntu-webmail/adapter.ts
                            │
          ┌─────────┬───────┼─────────┬────────────┐
          ▼         ▼       ▼         ▼            ▼
       auth.ts  sender.ts content.ts links.ts attachments.ts     ← 各自負責的檢查模組
          └─────────┴───────┼─────────┴────────────┘
                            ▼
                        Signal[]
                            │  score.ts
                            ▼
                         Verdict  ──►  ui/render.ts（面板）
```

---

## 3. 資料夾與負責人

| 路徑 | 做什麼 | 負責人 |
|---|---|---|
| `src/core/types.ts` | **共用介面**（改之前先在群組討論） | 全體 |
| `src/core/checks/auth.ts` | SPF / DKIM / DMARC | @markchang323 |
| `src/core/checks/content.ts` | 內文話術（中文為主） | @markchang323 |
| `src/core/checks/links.ts` | 連結 | @wzwr |
| `src/core/checks/attachments.ts` | 附件類型 | @wzwr |
| `src/core/checks/sender.ts` | 顯示名稱冒充、仿冒網域 | @Kiwiiiii |
| `src/core/data/` | 網域清單、關鍵字等資料（JSON） | 各自加 |
| `src/core/parse/` | 把 .eml 解析成 `ParsedMail` | @Kiwiiiii |
| `src/core/score.ts` | 把訊號加總成分數 | @Kiwiiiii |
| `src/platforms/ntu-webmail/` | 在 NTU WebMail（Roundcube）上自動讀信並掃描：`adapter.ts` 處理點開的信，`list-scanner.ts` 處理收件匣列表 | 待定 |
| `src/ui/` | 信件上方的結果面板（`render.ts`）、列表上的分數標記（`badge.ts`） | @Kiwiiiii |
| `src/popup/` | 點工具列圖示的介面：掃描狀態、設定開關、手動檢查 .eml | @Kiwiiiii |
| `src/platforms/settings.ts` | 使用者設定（存在 `chrome.storage.local`）；新增設定時在這裡加欄位和預設值 | @Kiwiiiii |
| `tests/` | 測試；`tests/fixtures/` 放測試信件 | 各自加 |

`src/core/` 裡的程式都是**純邏輯**：不連網路、不碰網頁、不用 `chrome.*`，所以可以直接用 `npm test` 測。

---

## 4. 共用介面（完整定義見 `src/core/types.ts`）

### 輸入：`ParsedMail`（一封解析好的信）

| 欄位 | 型別 | 說明 |
|---|---|---|
| `source` | `'eml' \| 'dom'` | `'dom'` 代表只從畫面讀到部分資訊，`headers` 和 `auth` 會是空的 |
| `from` | `Address \| null` | 寄件者，`{ name, address, domain }`，例如 `{ name: '臺大計算機中心', address: 'noreply@cc.ntu.edu.tw', domain: 'cc.ntu.edu.tw' }` |
| `replyTo` / `to` | `Address[]` | 回覆地址 / 收件者 |
| `returnPath` | `string \| null` | 信封寄件者 |
| `subject` | `string` | 主旨（已解碼） |
| `text` | `string` | 純文字內文（HTML 信會自動轉成純文字） |
| `html` | `string \| null` | HTML 內文 |
| `links` | `Link[]` | 所有連結，`{ href, text, host }`：`href` 是真正會去的網址，`text` 是畫面上看到的字 |
| `attachments` | `Attachment[]` | `{ filename, mimeType, size, content }`；從畫面讀取時 `content` 是 `null` |
| `headers` | `Header[]` | 全部標頭 `{ key, value }`，`key` 是小寫 |
| `auth` | `AuthResults \| null` | **只來自 NTU 伺服器**的認證結果：校外信有 `spf` / `dkim` / `dmarc`（由閘道 `mailgw*` 檢查）；校內信通常只有 `smtpAuth`（寄件者有登入 SMTP）。`null` = 拿不到可信結果（規則見 SPEC Q3） |

所有網域、地址都已經轉成**小寫**。

### 輸出：`Signal`

```ts
{
  id: 'sender.display-name-impersonation', // "category.short-name", unique across the project
  category: 'sender',                      // auth | sender | content | link | attachment
  points: 3,                               // positive = suspicious, negative = reassuring
  title: '寄件者自稱臺大單位，但不是從臺大網域寄出', // Chinese text shown to the user
  evidence: '臺大計算機中心 <xxx@gmail.com>',  // optional evidence, shown as plain text
}
```

**分數參考：** +1 輕微、+2 明顯、+3 嚴重、+5 幾乎確定是釣魚。

### 檢查模組：`Check`

```ts
type Check = (mail: ParsedMail, ctx: CheckContext) => Signal[];
```

輸入一封信，回傳 0 到多個訊號，沒發現問題就回傳 `[]`。`ctx.config` 裡有使用者設定（信任 / 封鎖網域）。

### 最終結果：`Verdict`

`{ score: 0–10, level: 'safe' | 'caution' | 'danger', signals, authChecked }`，由 `score.ts` 產生，UI 只看這個。

**計分規則重點：** 訊號分成四組（`auth+sender`、`content`、`link`、`attachment`），**負分只能抵銷同一組的正分**。所以「SPF/DKIM/DMARC 都通過」不能把「內文要你輸入密碼」的分數抵銷掉。

---

## 5. 寫一個新規則（4 步）

**① 在自己的檔案加規則**，例如 `src/core/checks/content.ts`：

```ts
import type { Check, Signal } from '../types';

export const checkContent: Check = (mail) => {
  const signals: Signal[] = [];

  if (/請.{0,6}輸入.{0,4}密碼/.test(mail.text)) {
    signals.push({
      id: 'content.asks-password',
      category: 'content',
      points: 3,
      title: '信件要求你輸入密碼',
    });
  }

  return signals;
};
```

**② 準備測試信件**：把 .eml 放進 `tests/fixtures/`（個資要先遮掉）。只測一個規則的話，也可以不用 .eml，直接用 `createMail()` 造一封（見 ③ 的範例）。

**③ 寫測試**，例如 `tests/content.test.ts`：

```ts
import { describe, expect, it } from 'vitest';
import { checkContent } from '../src/core/checks/content';
import { createMail } from '../src/core/parse/mail';
import { TEST_CONFIG } from './helpers';

describe('checkContent', () => {
  it('flags password requests', () => {
    const mail = createMail({ text: '請立即輸入您的密碼' });
    const ids = checkContent(mail, { config: TEST_CONFIG }).map((s) => s.id);
    expect(ids).toContain('content.asks-password');
  });
});
```

**④ 執行 `npm test`**，通過後發 PR。

> 新增一個**全新的檢查檔案**時，記得加到 `src/core/checks/index.ts` 的 `ALL_CHECKS`。

---

## 6. 三條一定要遵守的規則

1. **不連網路**：`src/core/` 裡不可以用 `fetch`。我們的賣點是「信件不離開電腦」。真的需要外部查詢，請先在 SPEC 討論。
2. **核心不碰網頁**：`src/core/` 裡不可以用 `document`、`window`、`chrome.*`，否則無法測試，也無法在其他信箱平台重用。
3. **不用 `innerHTML`**：信件內容是攻擊者寫的，放進畫面一律用 `textContent`，否則我們的面板會變成 XSS 漏洞。

---

## 7. 好用的工具函式

| 函式 | 位置 | 用途 |
|---|---|---|
| `registrableDomain(host)` | `src/core/util/domain.ts` | `cool.ntu.edu.tw` → `ntu.edu.tw`；`a.b.com.tw` → `b.com.tw`（會正確處理 `.edu.tw`、`.com.tw`） |
| `isSubdomainOf(host, parent)` | 同上 | `isSubdomainOf('cc.ntu.edu.tw', 'ntu.edu.tw')` → `true` |
| `hostOf(url)` | 同上 | 網址 → 主機名稱，失敗回傳 `''` |
| `createMail({...})` | `src/core/parse/mail.ts` | 寫測試時快速造一封信 |
| `ntuLookalike(host)` | `src/core/util/ntu.ts` | 網域是否假裝成臺大網域，例如 `ntu-edu.tw` → `{ kind: 'mimic' }`；不是就回傳 `null`。檢查連結網域也可以用 |
| `isNtuDomain(host)` / `isNtuRelatedDomain(host)` | 同上 | 是否為臺大網域 / 臺大或合法的相關網域 |
| `findNtuBrand(name)` | 同上 | 文字裡是否自稱臺大，例如 `'台大計中'` → `'臺大'`（會處理全形、台／臺、空白） |
| NTU 網域與名稱 | `src/core/data/ntu.json` | `import ntu from '../data/ntu.json'`；欄位說明見 SPEC Q7 |

---

## 8. 測試信件

`tests/fixtures/` 目前有：

| 檔案 | 情境 |
|---|---|
| `ntu-cc-legit.eml` | 計中公告（應該是安全）；校內信，`auth` 只有 `smtpAuth: 'pass'` |
| `fake-ntu-from-outside.eml` | 從外部偽造 `cc.ntu.edu.tw`，DMARC fail |
| `lookalike-ntu-edu-tw.eml` | 仿冒網域 `ntu-edu.tw`，認證全過，Reply-To 指向別處 |
| `gmail-display-name.eml` | Gmail 帳號取名「臺大計算機中心 NTU CC」，附 HTML 附件 |
| `forged-auth-header.eml` | 攻擊者在信裡自己寫了一筆「認證通過」的標頭 |
| `forged-internal-auth.eml` | 從校外寄來，卻假裝是 NTU COOL 寄的並偽造校內認證結果（應該要忽略） |
| `real-ntu-cool.eml` | **真實**的 NTU COOL 標頭路徑（內文已替換） |
| `real-external-trapa.eml` | **真實**的校外信標頭路徑（內文已替換） |

測試信件都使用 NTU 真實的標頭格式（閘道 `mailgw2.ntu.edu.tw`、網段 `140.112.0.0/16`）。測試時請用 `tests/helpers.ts` 的 `TEST_CONFIG`（等於預設設定）。
