# dataset/

Mail datasets used to write and measure the content check (`src/core/checks/content.ts`).
**Everything in this folder except this README is gitignored. Never commit it:** the files are large,
some contain real people's mail, and most licenses do not allow redistribution.

## What is here

| file | what | built by |
|---|---|---|
| `emails.jsonl` | **all mail datasets in one file** (86,390 mails), one mail per line. The content check is written from and measured on this. | `python3 scripts/build_dataset.py` |
| `domains.jsonl` | **all scam-domain lists in one file** (31,926 domains), one domain per line. For the blacklist. | `python3 scripts/build_domain_list.py` |

The original downloads (Kaggle CSVs, `NPA_165.csv`, `NPA_WEBURL.csv`, the TWNIC JSON, DataCon zips…)
were deleted after building the two files. Rebuilding does not lose them: a source whose original files
are missing is carried over from the existing `.jsonl`. To add or update a source, put its download in
`dataset/` (or where the tables below say) and run the build script again.

## emails.jsonl

```bash
python3 scripts/build_dataset.py      # → dataset/emails.jsonl (one mail per line); add new sources or your own mails
npx vitest run -c vitest.eval.config.ts   # → measures content.ts on the 20% test split, writes dataset/eval-content.md
python3 scripts/mine_phrases.py       # → candidate phrases for new rules (train split only)
```

`build_dataset.py` uses only the Python standard library. To include a new or updated source, put its
files where the table below says and run it again; GitHub sources are downloaded into `dataset/raw/`.

Each line of `emails.jsonl`:

```json
{"id": "datacon2023:day1/00ae16b0", "source": "datacon2023", "lang": "zh", "label": "bad",
 "year": 2023, "split": "train", "subject": "...", "text": "..."}
```

| label | meaning |
|---|---|
| `phishing` | steals passwords / data |
| `spam` | unwanted bulk mail, ads |
| `fraud` | advance-fee / money scams |
| `bad` | spam or phishing, not told apart (DataCon publishes them unlabeled) |
| `legit` | normal mail |
| `warning` | anti-scam notices: legit text that *talks about* scams, must not be flagged |

`split` is `train` (80%) or `test` (20%), fixed by a hash, so rules are written from train and measured on test.

## Sources

| source | language | put it at | where to get it | license |
|---|---|---|---|---|
| Kaggle "Phishing Email Dataset" (CEAS 2008, Enron, Ling, Nazario, Nigerian Fraud, SpamAssassin) | English | `dataset/english/*.csv` | kaggle.com/datasets/naserabdullahalam/phishing-email-dataset (free login) | per original corpus |
| 165 反詐騙 詐騙闢謠專區 | 繁體中文 | `dataset/NPA_165.csv` | data.gov.tw/dataset/38262 | 政府資料開放授權條款-第1版 |
| DataCon 2023 email track (unlabeled spam + phishing sent to Chinese universities) | 简体中文 | `dataset/raw/datacon2023/` (auto) | github.com/yaoyue123/datacon2023-spoof-email | none stated: local use only |
| PhishFuzzer seed set (phishing / spam / valid) | English | `dataset/raw/phishfuzzer_seed.json` (auto) | github.com/DataPhish/PhishFuzzer | CC BY-NC 4.0 |
| Phishing Pot (as packaged by PhishMMF) | mostly English, some other languages | `dataset/raw/phishing_pot.zip` (auto) | github.com/12345677876/PhishMMF | MIT (PhishMMF) |
| Your own mails (optional, the only real NTU data) | any | `dataset/own/phishing/*.eml`, `dataset/own/legit/*.eml` | NTU WebMail → 原始格式 (.eml) | yours; remove personal details |

## domains.jsonl

```json
{"domain": "0xboost.finance", "sources": ["npa165-invest"], "types": ["fake-investment"],
 "names": ["0xBoost"], "example_url": "www.0xboost.finance", "reports": 2,
 "first_seen": "2023-09-13", "last_seen": "2023-09-26", "created": null}
```

`domain` is the hostname without `www.`; `reports` sums every report; dates are `YYYY-MM-DD`;
`names` is the site name or who it impersonates, as the source wrote it.

| source id | list | where to get it | license |
|---|---|---|---|
| `npa165-invest` | 165反詐騙諮詢專線_假投資(博弈)網站 (30,248 domains, 2021-12 → 2025-12) | data.gov.tw/dataset/160055 | 政府資料開放授權條款-第1版 |
| `moda-twnic` | 數位產業署聲請詐騙網域名稱停止解析網址清單 (1,695 domains, 2023-06 → 2026-10) | data.gov.tw/dataset/165027 | same |
| `npa165-stop` | 165反詐騙諮詢專線_遭停止解析涉詐網站 (not downloaded yet) | data.gov.tw/dataset/176455 | same |

Each build also writes `src/core/data/scam-domains.json`, the copy bundled into the extension
(content.ts flags mails that mention or link to these domains, offline). Shared platforms such as
`play.google.com`, `lin.ee`, `github.io` and NTU's own domains are left out of that copy, because
matching is by domain. This JSON **is** committed: it is public government data.

The script recognizes each file by its columns, so the file names do not matter. Rows that are only an
IP address or have no top-level domain (e.g. `bitgin`) are skipped.

## Not used

TREC 2006 Chinese (withdrawn by NIST for privacy reasons); Cofacts `analytics.csv`
(page-view statistics, no message text; Cofacts' `articles.csv` would be usable).

## Known gaps

- **No Chinese legit mail.** Chinese false alarms can only be checked on `tests/fixtures/` and on
  your own mails in `dataset/own/legit/`. Adding 20–30 normal NTU mails there is the most useful next step.
- DataCon is simplified Chinese from mainland universities, and mostly ad spam; Taiwanese phishing
  wording differs a little.
- Phishing Pot contains German / Portuguese / French mails that the Chinese/English rules do not target.
