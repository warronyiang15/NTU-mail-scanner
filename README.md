# NTU-mail-scanner

NTU 2026 資安實務 Final Project

在**本機**檢查 NTU Mail 釣魚信的 Chrome extension：驗證寄件者，認得 NTU 的名稱與網域，並支援中文規則，信件不會傳到外部。

## 快速開始

```bash
npm install
npm test        # run tests
npm run build   # build into dist/, then load it via chrome://extensions → Load unpacked
```

## 文件

- [開發指南](docs/DEVELOPER-GUIDE.md)：專案架構、共用介面、怎麼新增規則
- [設計規格](docs/SPEC.md)：已決定的設計與待討論的問題
