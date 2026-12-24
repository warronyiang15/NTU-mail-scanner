# NTU Mail Scanner

Slides: https://docs.google.com/presentation/d/1h3mQXlN-xBjwiwiw325yxjjp5NHv7lmMYNCyitAgZjc/edit?usp=sharing

NTU 2026 資安實務 Final Project。以 Chrome Manifest V3 實作的 NTU Mail 安全檢查擴充功能。

本機檢查涵蓋寄件驗證、冒用身分、中文內容、可疑連結、HTML、追蹤像素及附件。VirusTotal 與 OpenAI 檢查預設停用；基本功能不需要 API 金鑰。

## 環境需求

- Google Chrome。
- Node.js 22.x（22.12.0 以上）或 24.x，以及隨附的 npm。
- Git；也可從 GitHub 下載並解壓縮專案 ZIP。

可先確認本機的 Node.js 與 npm 版本：

```bash
node --version
npm --version
```

## 下載與建置

若尚未下載專案：

```bash
git clone https://github.com/warronyiang15/NTU-mail-scanner.git
cd NTU-mail-scanner
```

若已有專案，直接在終端機進入包含 `package.json` 的 `NTU-mail-scanner/` 資料夾，再執行：

```bash
npm ci
npm run build
```

`npm ci` 依照 `package-lock.json` 安裝依賴；`npm run build` 會依序建置彈出視窗、背景 service worker 及信箱頁面的 content script，輸出至 `dist/`。

建置完成後，應能在 `dist/` 內找到 `manifest.json`、`worker.js`、`content-ntu-webmail.js`、`popup/` 及 `assets/`。不需要另外啟動網站伺服器。

## 安裝至 Google Chrome

1. 在 Chrome 網址列輸入 `chrome://extensions`。
2. 開啟右上角的「開發人員模式」（Developer mode）。
3. 點選「載入未封裝項目」（Load unpacked）。
4. 選擇剛才建置產生的 **`NTU-mail-scanner/dist/` 資料夾**。此資料夾內必須直接包含 `manifest.json`。
5. 確認擴充功能清單出現 **NTU Mail Scanner**，且處於啟用狀態。
6. 點選 Chrome 工具列的擴充功能圖示，將 NTU Mail Scanner 釘選，方便開啟設定與純文字預覽。
7. 登入 [NTU Mail](https://wmail1.cc.ntu.edu.tw/rc/)。若信箱原本已開啟，請重新整理該頁面。

安裝流程亦可參考 [Chrome 官方說明](https://developer.chrome.com/docs/extensions/get-started/tutorial/hello-world#load-unpacked)。

## 開始使用

點選工具列上的 NTU Mail Scanner，在「設定」選擇需要的功能：

| 設定 | 功能 |
| --- | --- |
| 自動掃描未讀信件 | 掃描目前列表頁面的未讀信件，並提供純文字預覽。 |
| 開啟信件時掃描 | 在信件預覽窗格或完整信件頁面顯示檢查結果。 |
| 連結掃描 | 檢查網域、顯示文字與目的地差異，以及可疑協定、下載或轉址線索。點擊防護需同時啟用「開啟信件時掃描」。 |
| 附件掃描 | 比對檔名、宣告類型與檔頭，檢查 ZIP 目錄及 HTML 附件。 |

若只希望在開信後掃描，關閉「自動掃描未讀信件」，保留「開啟信件時掃描」即可。

也可以展開「手動檢查 .eml 檔」，選擇 `.eml` 檔案，或貼上包含標頭的原始信件並按「掃描」。手動匯入不需要登入信箱。信箱頁面整合僅支援上述 NTU Mail 網址。

## 更新程式與重新載入

程式碼變更或取得新版本後，在專案資料夾重新建置：

```bash
npm ci
npm run build
```

接著：

1. 回到 `chrome://extensions`，找到 NTU Mail Scanner。
2. 點選擴充功能卡片上的「重新載入」圖示。
3. 重新整理已開啟的 NTU Mail 頁面，再檢查結果。

完整更新流程為：**建置 → 重新載入擴充功能 → 重新整理信箱**。

## 選用外部服務

### VirusTotal

1. 展開擴充功能中的 VirusTotal 設定，輸入自己的 API 金鑰並啟用服務。
2. 選擇網址查詢方式：不查詢、每封信逐一確認網域，或自動查詢符合條件的網址。
3. 視需要啟用「查詢附件雜湊」或「允許自動上傳指定附件」，並選擇各自允許的副檔名。
4. 設定每小時查詢上限，按「儲存授權」，並在 Chrome 詢問時允許連線至 VirusTotal。

網址與附件共用每小時上限，預設為 **20 次**。新網址查詢、附件雜湊查詢及完整檔案上傳各計一項；快取結果及已上傳附件的進度查詢不計入此上限。計數保存在本機，重新載入擴充功能後仍有效，每個整點開始新的計數窗口。另有每分鐘及每日請求限制。

此限制僅管理目前瀏覽器的用量，無法限制同一金鑰在其他裝置或程式中的使用。完整附件上傳必須另外啟用；查無雜湊報告不會自動取得上傳授權。

### OpenAI 檢查

1. 展開「OpenAI 檢查」，輸入自己的 OpenAI API 金鑰並啟用。
2. 在「允許傳送的資料」勾選要提供的內容：主旨與內文摘錄、寄件資訊、附件資訊／支援的文字摘錄，或公開網站查詢。
3. 若需自動分析未讀信件，同時啟用「自動以 OpenAI 檢查未讀信件」及本機的「自動掃描未讀信件」。
4. 儲存設定，並在 Chrome 詢問時允許連線至 OpenAI。

OpenAI 檢查使用 API 帳戶的額度，結果以獨立分數顯示，不覆蓋本機分數。兩種外部服務均會快取結果並合併相同的同時查詢；更改允許的資料範圍可能產生新的查詢。

### 資料與金鑰

- 啟用外部服務後，才會依授權範圍將資料傳送給對應服務。關閉連結或附件掃描，也會停用相應的外部查詢。
- 金鑰保存在 Chrome 本機儲存區，限制為擴充功能可信任的執行環境讀取，不會寫入程式碼。此儲存區並非作業系統金鑰圈，請勿分享瀏覽器個人資料目錄或已填入金鑰的畫面。
- 自動遮蔽僅涵蓋部分常見個資格式，不能保證完整匿名。完整附件上傳會分享檔案內容，請只對適合分享的資料啟用。

## 開發與驗證

提交或展示前，可執行：

```bash
npm test
npm run typecheck
npm run build
```

| 指令 | 用途 |
| --- | --- |
| `npm test` | 執行所有自動化測試。 |
| `npm run test:watch` | 持續執行與變更相關的測試。 |
| `npm run typecheck` | 執行 TypeScript 型別檢查。 |
| `npm run build` | 完整建置 Chrome 擴充功能。 |
| `npm run dev` | 監看彈出視窗與背景 service worker 的建置；不包含 content script，完整驗證仍需執行 `npm run build`。 |

API 整合測試使用模擬服務，不消耗真實 API 額度。正式展示前，仍需使用自己的測試信箱及金鑰確認實際操作。

## 掃描範圍與限制

- 未讀列表只處理目前頁面的未讀信件，每封最多讀取 **256 KiB**；開啟或手動匯入的原始信件最多解析 **8 MiB**。
- 原始信件下載／串流讀取逾時為 **15 秒**；MIME 解析限制為 **32 層**、**256 個 part**、合計 **256 KiB 標頭**。超限或無法解析時會顯示掃描不完整／失敗；無法確認完整原文時不執行外部檢查。
- HTML、連結數量及附件／ZIP 檢查各有資源上限。加密、不支援、截斷或超限內容會標示未完成；附件不會被執行，也不提供完整惡意程式沙箱分析。
- 本機連結檢查不會自動造訪目的網站或解析所有重新導向。右鍵開啟、複製網址及網頁程式自行跳轉可能不受點擊防護保護。
- 可疑 HTML 警告與純文字預覽可協助判讀風險，不能取代 Roundcube 的安全更新。內容腳本於 `document_idle` 執行，無法保證攔截已渲染內容中的 XSS，也不會阻擋所有遠端圖片載入。
- VirusTotal、OpenAI 與本機規則都可能誤判；低分不代表保證安全。

## 專案文件

- [開發指南](docs/DEVELOPER-GUIDE.md)：專案架構、共用介面與新增規則的方法。
- [設計規格](docs/SPEC.md)：設計決策與討論紀錄。
