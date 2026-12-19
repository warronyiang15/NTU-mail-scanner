# 設計規格（SPEC）

這份文件記錄**已經決定的設計**和**還在討論的問題**。實作方式請看 [DEVELOPER-GUIDE.md](DEVELOPER-GUIDE.md)。

狀態標記：✅ 已決定 / 完成 · 🟡 暫定（先這樣做，可以改） · ❓ 待確認（缺資料） · ⬜ 尚未開始

---

## 1. 目標與範圍

一個 Chrome extension，在**使用者的電腦上**檢查 NTU Mail 的信件是否為釣魚信，並用中文說明理由。

和現有工具的差異（來自期中研究）：

1. 只採信 NTU 收信伺服器自己產生的認證結果
2. 認得 NTU 的名稱與網域（抓 `ntu-edu.tw`、「臺大計算機中心」Gmail 帳號）
3. 有中文規則
4. 在本機執行，信件不外傳
5. 支援 NTU WebMail

### 目前進度（2026-12-17）

| 部分 | 狀態 |
|---|---|
| 專案骨架、共用介面、測試 | ✅ 完成（72 個測試） |
| 解析原始信、受信任的認證結果（Q3） | ✅ 完成，用真實 NTU 信件驗證過 |
| NTU WebMail：點開信件時掃描（Q4） | ✅ 可用，在真實 WebMail 上讀到原始信 |
| NTU WebMail：收件匣列表預先掃描（Q13） | ✅ 可用，在真實 WebMail 上確認排版與其他資料夾 |
| popup：掃描狀態與設定（Q14） | ✅ 可用 |
| sender 檢查（顯示名稱冒充、仿冒網域，Q8） | ✅ 完成 |
| 其他四個檢查模組（auth / content / link / attachment） | ⬜ **尚未實作**，所以目前只有冒充臺大的信會有分數 |
| 評估資料與實驗（Q11） | ⬜ 尚未開始 |

---

## 2. 已決定的設計

| # | 項目 | 決定 | 狀態 |
|---|---|---|---|
| D1 | 技術 | TypeScript + Vite（打包）+ Vitest（測試），Manifest V3 | ✅ |
| D2 | MIME 解析 | 使用 `postal-mime`（MIT，可在瀏覽器執行） | ✅ |
| D3 | 網域判斷 | 使用 `tldts`（Public Suffix List），把 `a.edu.tw` 和 `b.edu.tw` 視為不同組織，避免 iris 的錯誤 | ✅ |
| D4 | 分層 | `core/`（純邏輯，可在 Node 測試）／`platforms/`（各信箱平台）／`ui/`（面板） | ✅ |
| D5 | 檢查模組 | 每個模組是純函式 `(ParsedMail) => Signal[]`，互不依賴，某個模組出錯不影響其他模組 | ✅ |
| D6 | 不連網 | `core/` 不做任何網路請求；只會向 NTU WebMail 本身下載原始信。manifest 只要求 `storage` 權限（存設定） | 🟡 見 Q6 |
| D7 | 防 XSS | 信件內容只用 `textContent` 顯示；面板放在 Shadow DOM 內，和網頁的 CSS 互不影響 | ✅ |
| D8 | 拿不到原始信時 | 改從畫面讀資料（`source = 'dom'`），`authChecked = false`，面板顯示「未驗證寄件者」 | ✅ |
| D9 | 保底 demo | popup 可以手動上傳 / 貼上 .eml，不依賴 WebMail 整合 | ✅ |
| D10 | 列表預先掃描 | 收件匣列表上的每封信不用點開就先掃描，分數標在主旨前面（見 Q13） | ✅ |
| D11 | popup 與設定 | 點工具列圖示：顯示目前 WebMail 分頁這一頁的掃描狀態、兩個設定開關、手動檢查 .eml（見 Q14） | ✅ |

---

## 3. 待討論的問題

### Q1. 分數範圍與門檻 🟡

- **目前：** 0–10 的整數；0–2 安全、3–5 注意、6–10 危險（`src/core/score.ts` 的 `SCORING`）。
- **選項：** 0–10（直觀，和 iris 相同）或 0–100（可以分得更細，但規則式的加分本來就很粗，細分意義不大）。
- **待決定：** 門檻要等規則都寫完，用測試信件實際跑過再調整。

### Q2. 計分方式 🟡

- **目前：** 把所有訊號的分數相加，但先分成四組：`auth+sender`、`content`、`link`、`attachment`。每組總分最低是 0，所以**負分只能抵銷同組的正分**。
- **原因：** iris 讓「認證全部通過」的 −3 分抵銷了「索取密碼」等內文分數，結果漏抓仿冒網域的信（仿冒網域的認證當然全過）。
- **待決定：**
  - 分組方式是否合理？例如「連結指向 NTU 網域」的負分，是否應該可以抵銷 sender 組？

- **已決定（2026-12-19）：** auth 的「三項都通過」**不給負分**。仿冒網域（例如 `ntu-edu.tw`）三項一定全過，負分會把 sender 抓到的分數抵銷掉。真的需要時，只在 From 本身是 NTU 網域時給小負分。
  - 要不要加「組合規則」：例如「仿冒 NTU」+「要求輸入密碼」同時出現時直接判定危險？

### Q3. 受信任的認證結果 ✅

**問題：** 攻擊者可以在信裡自己寫一筆「spf=pass dkim=pass」的 `Authentication-Results`（iris 就被這樣騙過）。我們必須分辨哪一筆是 NTU 伺服器寫的。

**實際觀察（2026-12-17，兩封真實信的完整路徑，由上而下是由新到舊）：**

| 校外信（trapa.tw） | 校內信（NTU COOL） |
|---|---|
| `Received: from msa by msa with LMTP`（放進信箱） | `Received: from msa by msa with LMTP` |
| `Received: from mailgw2 [140.112.254.34] by msa` | `Received: from mailgw1 [140.112.254.33] by msa` |
| `Authentication-Results: mailgw2.ntu.edu.tw; spf=… dkim=… dmarc=…` | （閘道**沒有**加認證結果） |
| `Received: from mail-pg1-f177.google.com [209.85.215.177] by mailgw2` ← **從校外進來** | `Received: from mx1.cool.ntu.edu.tw [140.112.168.82] by mailgw1` |
| （以下是校外寫的） | `Authentication-Results: mx1.cool.ntu.edu.tw; auth=pass …` |

**從中得知：**

- 校內信**也會經過閘道**，但閘道只替校外信加認證結果。所以「只看最上面那一筆」不夠安全：如果閘道沒加，最上面那筆可能就是攻擊者寫的。
- 每一行 `Received` 是由收信的伺服器寫的，方括號裡的 IP 是它實際看到的連線來源，寄件者無法偽造。

**規則（已實作，`parse/received.ts` 與 `parse/auth-results.ts`）：**

1. 由上往下看 `Received`，找到第一個「來源 IP 不在 NTU 網段（`140.112.0.0/16`）」的那一行，也就是**信從校外進入 NTU 的地方**。
2. 只有這一行**以上**的標頭是 NTU 伺服器寫的，以下的可能是任何人寫的。
3. 在這個範圍內，取最上面一筆 authserv-id 屬於 `ntu.edu.tw` 的 `Authentication-Results`。

| 情況 | 結果 |
|---|---|
| 校外信 | 採用閘道 `mailgw*` 的 SPF/DKIM/DMARC |
| 校內信（每一站都在 NTU 網段） | 採用寄件伺服器的結果，通常只有 `auth=pass`（存在 `AuthResults.smtpAuth`） |
| 從校外偽造校內的認證結果 | 偽造的那筆在「進入點」以下 → 忽略，顯示「未驗證寄件者」（`tests/fixtures/forged-internal-auth.eml`） |
| 完全沒有 `Received` | 不信任任何認證結果 |

其他細節：

- 閘道把 SPF 分三筆回報（`smtp.pra`、`smtp.mailfrom`、`smtp.helo`），只採用 `smtp.mailfrom` 那筆。
- 判斷 IP 時取 `Received` 裡**最後一組**括號中的 IP（伺服器記錄的），不取 HELO 名稱裡夾帶的 IP。

**已知限制：**

- 目前只認 IPv4。NTU 伺服器若用 IPv6 互傳，那一站會被當成校外，結果是「未驗證寄件者」（安全的一方），不會誤信。
- 如果有人**在校內網段**用不需要登入的伺服器轉寄，並自己寫一筆偽造的認證結果，而沿路的 NTU 伺服器都沒有加自己的結果，這筆偽造的會被採信。這需要校內網路權限，期末先不處理。
- NTU 是否還有 `140.112.0.0/16` 以外的網段（例如臺大醫院、IPv6）？目前不知道，需要時加進 `config.internalNetworks`。

### Q4. NTU WebMail 整合 🟡

**已確認（2026-12-17）：**

| 項目 | 結果 |
|---|---|
| 網址 | `https://wmail1.cc.ntu.edu.tw/rc/`（頁面標題：NTU Webmail for Students [2020/05以後入學][學號帳號校友]） |
| 系統 | Roundcube，elastic 介面 |
| 預覽 | 在收件匣點一封信，內容會載入 `iframe#messagecontframe`，網址是 `?_task=mail&_action=preview&_uid=…&_mbox=…` |
| 完整檢視 | 雙擊一封信，主頁面網址變成 `?_task=mail&_action=show&_uid=…&_mbox=…` |
| 原始信 | 選單裡有「顯示郵件原始內容」和「原始格式 (.eml)」 |

**目前做法：**

- content script 在 `wmail1.cc.ntu.edu.tw/rc/*` 的**所有 frame** 執行（`all_frames`），只在「網址是預覽或完整檢視」的那個 frame 動作。每打開一封信，Roundcube 都會載入新的頁面，所以每封信會掃描一次。
- 用使用者的登入狀態，對同一網站發出 `?_task=mail&_action=viewsource&_uid=…&_mbox=…&_save=1` 的請求，下載完整原始信。
- 下載失敗（例如登入逾時、回傳登入頁）時，改成從畫面讀內文和連結（`source = 'dom'`）。
- 開發期間（`runner.ts` 的 `DEBUG = true`），每讀到一封信會在 DevTools Console 印出讀到的內容。**正式發布前要改成 `false`。**

**已在真實 WebMail 上確認：**

- `viewsource` **需要** Roundcube 的 `_token`。直接在網址列打開會得到「要求檢查失敗」。scanner 會從頁面的 `rcmail.set_env(...)` 讀出 token 並帶上，可以正常下載。
- 下載原始信**不會**把信標成已讀。

**還沒確認：**

1. 結果面板插在 `#messagebody` 前面，位置看起來是否合適。
2. 從畫面讀取的備案目前只讀內文和連結，寄件者和主旨的位置要看實際畫面再補。

**待決定：**

- 2020/05 以前入學的學生和教職員是用其他 WebMail 網址嗎？如果是，要一起加進 manifest。
- 由誰負責這部分。

### Q5. 支援範圍：NTU WebMail 還是轉寄到 Gmail 的信？❓

- 很多同學把 NTU 信轉寄到 Gmail。轉寄後最上面的 `Authentication-Results` 是 Gmail 加的，而且轉寄會讓原寄件者的 SPF 失敗。
- **選項：**
  - (a) 只支援 NTU WebMail
  - (b) 也支援 Gmail，但信任清單要加入 Gmail，並處理轉寄的情況（ARC 標頭）
- **建議：** 期末先做 (a)，Gmail 列為未來工作。

### Q6. 是否允許連網查詢 🟡

| 功能 | 會送出什麼 | 建議 |
|---|---|---|
| 網址信譽（Google Safe Browsing 等） | 網址或網址的 hash | 期末不做；之後可做成**預設關閉**的選項 |
| 附件 hash 查詢（VirusTotal） | 檔案 hash | 不做 |
| LLM 評分 | 信件內容 | 不做，除非使用本機模型 |
| 查 DNS（例如網域註冊多久） | 網域名稱 | 待討論 |

### Q7. NTU 網域與名稱清單 🟡

**目前**（`src/core/data/ntu.json`）：

| 欄位 | 內容 | 用途 |
|---|---|---|
| `domains` | `ntu.edu.tw`（包含所有子網域） | 真正的臺大網域 |
| `relatedDomains` | **空的，待補** | 合法寄出臺大相關信件的其他網域，可以用臺大名稱而不被標記 |
| `otherOrgDomains` | `ntu.edu.sg`（新加坡南洋理工，也叫 NTU） | 長得像但真實存在的組織，不算仿冒 |
| `brandNames` | 臺大、國立臺灣大學、計資中心、NTU、NTU COOL、myNTU… | 顯示名稱的比對（`台` 會先轉成 `臺`，只要列 `臺` 的寫法） |
| `brandTokens` | `ntu`、`ntucool`、`myntu` | 網域切段後的關鍵字 |

`計中` 從名稱清單拿掉了，因為它會出現在「設計中心」「統計中心」裡；改用 `臺大計中`。

**`relatedDomains` 還沒補的影響：** 從臺大醫院（`ntuh.gov.tw`）、校友會、SurveyCake、Google 表單等網域寄出、顯示名稱又寫了「臺大」的**真的信**，會被標成「寄件者名稱自稱臺大」（+3，等級「注意」）。不會被當成仿冒網域，也不會到「危險」。

**待決定：** 臺大醫院、校友會、學生會、學校常用的外部服務，哪些要放進 `relatedDomains`？需要組員提供實際收到的寄件網域。

### Q8. 寄件者冒充臺大（sender 檢查）✅

**原則：** 只和臺大的網域、名稱比對，不和全球品牌清單比。iris 就是因為比對全球品牌，才把 Uber 的 `sng.link` 誤判成仿冒 ING 銀行。

**規則（`src/core/checks/sender.ts`）：**

| id | 條件 | 分數 |
|---|---|---|
| `sender.lookalike-domain` | 寄件網域假裝成臺大網域（見下表） | +5 |
| `sender.display-name-impersonation` | 顯示名稱含臺大名稱，但不是從臺大或 `relatedDomains` 寄出 | +3 |
| `sender.display-name-address` | 顯示名稱裡寫了另一個網域的信箱地址，例如 `"noreply@ntu.edu.tw" <evil@gmail.com>` | +3 |
| `sender.lookalike-reply-path` | Reply-To 或 Return-Path 的網域假裝成臺大網域（和 From 不同網域時） | +3 |
| `sender.ntu-keyword-domain` | 網域切段後有一段是 `ntu`，例如 `ntu-mail-verify.com` | +2 |
| `sender.reply-to-mismatch` | Reply-To 和 From 屬於不同組織（電子報常這樣用，所以只給 +1） | +1 |
| `sender.user-blocked` | 寄件網域在使用者的封鎖清單 | +5 |

使用者信任的網域（`userAllowDomains`）不會產生任何 sender 訊號。From 是真的 `@ntu.edu.tw` 但其實是偽造的，由 auth 檢查（DMARC）負責，不在這裡。

**仿冒網域的判斷（`src/core/util/ntu.ts` 的 `ntuLookalike`，links.ts 也可以用）：**

| 種類 | 例子 | 判斷方式 |
|---|---|---|
| 放在別的網域前面 | `ntu.edu.tw.evil.com` | 主機名稱以 `ntu.edu.tw.` 開頭，但不是臺大 |
| 只差符號或外形相似的字 | `ntu-edu.tw`、`ntu-edu.com`、`ntu-edu.tvv` | 拿掉 `.` `-` `_`、把 `rn`→`m`、`vv`→`w`、`0`→`o`、`1`→`l` 之後含有 `ntuedu` |
| 只差一個字 | `ntu-eud.tw`、`nut-edu.tw` | 和 `ntuedu` 或 `ntuedutw` 的編輯距離 ≤ 1（相鄰兩字對調算一次） |
| 夾帶 ntu | `ntu-mail-verify.com` | 切段後有一段等於 `ntu`、`ntucool`、`myntu`（`ntust` 不算） |

**為什麼不會誤判其他學校：** `ntnu`（師大）、`nthu`（清大）、`ntut`（北科）、`ntue`（北教大）都和 `ntu` 只差一個字，但 `.edu.tw`、`.gov.tw` 只有真的機構能申請，所以這兩個後綴底下不做「差一個字」和「夾帶 ntu」的比對。`ntu.edu.sg` 在 `otherOrgDomains` 裡。

**測試信的結果：** `lookalike-ntu-edu-tw` 9 分（危險）、`gmail-display-name` 3 分（注意，還沒有內文和連結規則）、三封真實或合法的信都是 0 分。

**已知限制與待討論：**

1. 同形字（IDN，例如用西里爾字母 `о` 假裝 `o`，網域是 `xn--…`）**沒有處理**，2026-12-19 決定先不做。
2. 社團用 Gmail、取名「台大 XX 社」：目前會提醒（+3，注意），之後可以再討論。
3. 中文名稱是直接找子字串，像「舞臺大師」這種名稱也會被當成含有「臺大」。目前沒遇到，先不處理。
4. 從畫面讀資料時（`source = 'dom'`）讀不到寄件者，這些規則不會動作。

### Q9. 附件檢查範圍 ✅

只做**類型檢查**（執行檔、雙副檔名、含巨集的 Office 檔、HTML 附件、加密壓縮檔），**不做**防毒掃描。原 TODO 寫的「Malware」要改成這個說法，簡報也不要宣稱可以偵測惡意程式。

### Q10. 從畫面讀資料時的計分 🟡

拿不到原始信時沒有認證結果，`auth` 組的分數一定是 0。要不要另外加分（例如 +1）？還是只在面板上提示？**目前：** 只提示，不加分。

### Q11. 評估資料 ❓

- 期中找到的三個資料集都沒有中文或 NTU 的信。
- **建議：**
  - 收集計中公告過的釣魚信範例
  - 組員信箱裡的真實信件（個資要遮掉）
  - 加上 `tests/fixtures/` 裡自己寫的信
- 計算漏抓率與誤判率，並和 iris、GoPhishFree 比較。

### Q12. 使用者設定 🟡

- **已完成：** 用 `chrome.storage.local` 存設定，popup 有兩個開關（見 Q14）。新增設定的方式：在 `src/platforms/settings.ts` 加欄位和預設值。
- **還沒做：** 使用者自訂的信任 / 封鎖網域。`Config` 已經預留 `userAllowDomains` 和 `userBlockDomains`，但目前沒有介面可以設定，檢查模組也還沒使用。

### Q13. 收件匣列表預先掃描 ✅

**做法（`platforms/ntu-webmail/list-scanner.ts`）：**

- 在收件匣主頁面讀取列表的每一列。列的 id 是 `rcmrow` 加上 base64url 編碼的信件代號，例如 `rcmrowNDEyNA` → `4124`。
- 用和點開信件相同的 `viewsource` 網址下載原始信、計分，把彩色分數標記放在主旨前面。滑鼠移到標記上，會顯示等級、前三個理由，以及是否未驗證寄件者。
- 灰色 `?` 代表無法掃描，原因也寫在滑鼠提示裡。

**降低負擔的設計：**

| 項目 | 設定 |
|---|---|
| 每封只下載 | 前 256 KB（標頭與內文；大附件通常不會下載到） |
| 同時下載數 | 最多 2 封 |
| 快取 | 同一次開啟 WebMail 期間，掃過的信不重掃（翻頁、切換資料夾回來會直接顯示） |

**安全檢查：** 下載後會比對「列表上顯示的主旨」和「下載到的信的主旨」。不一致就顯示 `?`，不顯示分數。這是為了避免判斷錯目前所在的資料夾時，把別封信的分數標到這一列上。

**已在真實 WebMail 上確認（2026-12-17）：**

- 下載原始信**不會**把信標成已讀。
- 標記放在主旨格最前面，排版正常。
- 切換到其他資料夾也能正確掃描（資料夾從左側清單的 `#mailboxlist li.selected > a` 讀取）。

**已知限制：** 只讀前 256 KB，所以附件的檢查可能不完整。列表的分數可能和點開後的完整結果略有不同，滑鼠提示會註明這一點。

**開關：** 可以在 popup 的設定裡關掉（Q14）。

### Q14. popup（點工具列圖示的介面）✅

**狀態區**（每秒更新）：向目前分頁的 WebMail 主頁面詢問「這一頁」的掃描結果。

- 目前資料夾名稱、這一頁有幾封信
- 危險 / 注意 / 安全各幾封；掃描中時顯示進度條
- 無法掃描幾封、未驗證寄件者幾封
- 「最需要注意的信」：分數在「注意」以上的前 5 封，列出分數和主旨
- 標題旁的圓點顏色 = 這一頁最高的等級
- 目前分頁不是 WebMail 時，顯示「開啟 NTU WebMail」按鈕

**設定區**（存在 `chrome.storage.local`，manifest 因此新增 `storage` 權限）：

| 設定 | 預設 | 說明 |
|---|---|---|
| 自動掃描收件匣列表 | 開 | 關掉後會移除列表上的標記、停止尚未開始的下載 |
| 點開信件時顯示完整結果 | 開 | 關掉後會移除信件上方的面板 |

改動會**立即套用**到已開啟的 WebMail 分頁，不用重新整理。

**手動檢查 .eml**：原本 popup 的功能，收進最下方的折疊區。

**暫緩（2026-12-17 決定先維持現狀，之後有需要再做）：**

1. 掃描整個資料夾：目前只掃描與統計**畫面上這一頁**（約 50 封）。要掃整個資料夾，得自己呼叫 Roundcube 的列表 API 逐頁讀取，對伺服器的負擔大很多。
2. 點「最需要注意的信」直接在 WebMail 打開那封信：目前只能看，不能點。
3. 更多設定：只標出「注意」以上的信（隱藏綠色標記）、調整每封讀取的大小、使用者自訂的信任 / 封鎖網域（見 Q12）。

## 4. 修改紀錄

| 日期 | 內容 |
|---|---|
| 2026-12-17 | 初版：專案骨架與待討論問題 |
| 2026-12-17 | Q4：確認 NTU WebMail 是 Roundcube，接上讀取原始信的流程 |
| 2026-12-17 | Q3：依真實信件，信任 `mailgw*.ntu.edu.tw`；解析器支援閘道格式與 `auth=pass` |
| 2026-12-17 | Q3：改用 `Received` 路徑判斷可信範圍，校內信也能驗證 |
| 2026-12-17 | D10 / Q13：收件匣列表預先掃描 |
| 2026-12-17 | D11 / Q14：popup 顯示掃描狀態與設定開關 |
| 2026-12-17 | 新增「目前進度」；整理 Q4、Q12、Q13、Q14 的確認結果與暫緩項目 |
| 2026-12-19 | Q8：sender 檢查完成；Q7：`ntu.json` 新增 `relatedDomains`、`otherOrgDomains`、`brandTokens`；Q2：auth 全部通過不給負分 |
