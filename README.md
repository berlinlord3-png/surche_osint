# 0xSurchi · CYBERMIND FREE EDITION 🛡️

**Owner-only cybersecurity and IT assistant — Render edition**

## تایبەتمەندییەکان

- بۆتەکە تەنیا بۆ خاوەنی ئایدی **5583813672** ـە، لە چاتی تایبەتی. هیچ کلیلی خاوەن یان /unlock پێویست نییە.
- پشتگیری: **@sura_russ** (دوگمەی ڕاستەوخۆ لە مێنیو).
- مێنیوی کوردی، عەرەبی، ئینگلیزی؛ Gemini 3.8 Flash / Gemini 3.1 Flash-Lite (optional)؛ 10 بەشی AI.
- 8 ئامرازی پشکنینی ناوخۆیی و 10 ڕێبەری بەرگری و IT، بێ API ـی AI.
- ڕاپۆرتی Markdown ـی پشکنین: پلەی گرنگی، شوێنی هێڵ، ڕێنمایی چاککردنەوە، سەرچاوە و SHA-256.
- ئاماری ژمارەی داواکاری، توکنی AI، پشکنینی ناوخۆیی و هەوڵی چوونەژوورەوەی نامۆڵەتپێدراو؛ SQLite تەنیا ئامار تۆمار دەکات.
- بیرگەی کاتی گفتوگۆ و ڕاپۆرت لە RAM؛ /new بۆ پاککردنەوە.
- Docker و healthcheck، تاقیکردنەوەی خۆکار، GitHub Actions.

## دەستپێکردن لە Render ـی ئێستا

1. ZIP ـەکە بکەرەوە و **هەموو فایلەکانی ناو CyberMind_Free** بخەرە ناو root ـی repository ـەکەت (لەوانە bot.py, audit.py, knowledge.py, Dockerfile و requirements.txt). تەنیا bot.py بەس نییە. فایلە کۆنەکانی کامێرا/C2 مەهێڵەوە.
2. لە BotFather تۆکنی ئاشکرا بگۆڕە. لە Render > Service > Environment ناوی **BOT_TOKEN** و تۆکنی نوێ دابنێ.
3. بۆ ئامرازە ناوخۆییەکان هیچ API Key ـێک پێویست نییە. بۆ گفتوگۆی Gemini، تەنیا ئەگەر مەرجەکانی Google (لەوانە تەمەنی ١٨ ساڵ و سەرەوە و شوێنی مۆڵەتپێدراو) دەپارێزیت، GEMINI_API_KEY ـی پڕۆژەی Free Tier ـی بێ Billing دانبێ. ئەگەر مۆڵەتت نییە یان کلیلت نییە، هەر ئامرازە ناوخۆییەکان بەکاربهێنە.
4. هەمان Web Service ـی Docker بەکاربهێنە. Health Check Path = **/healthz**. PORT لەلایەن Render دانرێت.
5. Manual Deploy > Deploy latest commit. تەنیا یەک instance بە هەمان تۆکن.
6. بە ئەکاونتی ئایدی 5583813672 لە چاتی بۆت **/start** بنێرە.

**گرنگ:** تۆکن لە کۆدی GitHub دانەنراوە. هیچ .env ـێکی ڕاستەقینەش upload مەکە. Render ـی پارەدراو هاوستینگ دابین دەکات. ئەم وەشانە هیچ داواکارییەک بۆ Claude نانێرێت. ئەگەر دۆخی Free Tier ـی Google بێ Billing بێت، داواکارییەکانی ناو سنوور بەخۆڕایین. Billing چالاک مەکە بۆ ئەوەی خەرج نەکەیت.

## Upgrade from Suite

For an already uploaded repo, update bot.py, tests.py, README.md, TEST_RESULTS.txt and render.yaml. Add Dockerfile at the root if missing; the audit.py, knowledge.py and requirements.txt in the previous Suite are unchanged. Keep BOT_TOKEN in Render Environment. The older ANTHROPIC_API_KEY is no longer read. Do not activate Cloud Billing. The optional Gemini client cannot verify account billing status: you must use an eligible unbilled free project and stay within provider quota. On HTTP 429 the bot stops and offers the offline tools; no automatic paid model fallback.

## بەکارهێنان

| فرمان | کار |
|---|---|
| /start, /menu | مێنیوی سەرەکی |
| /tools | ئامرازە ناوخۆییەکان |
| /guides | ڕێبەری بەرگری |
| /report | داگرتنی دوایین ڕاپۆرتی ناوخۆیی |
| /stats, /admin | ئاماری ئەدمین |
| /new | پاککردنەوەی RAM ـی گفتوگۆ و ڕاپۆرت |
| /help | ڕێنمایی |

بۆ AI، بەش و مۆدێل هەڵبژێرە و پرسیار بنێرە. بۆ پشکنینی ناوخۆیی، /tools، جۆری پشکنین هەڵبژێرە و دەق یان فایل بنێرە (UTF-8 تا 80 KB). گەڕانەوە بۆ AI بە دوگمەی تایبەت یان هەڵبژاردنی بەش/مۆدێل.

| ئامراز | جۆری داتا |
|---|---|
| Python code audit | Python source; checks AST and patterns |
| HTTP headers | Pasted response headers, no live URL fetch |
| SSH configuration | Pasted sshd_config text |
| Log analysis | Redacted logs; counts of matching patterns |
| Docker audit | Dockerfile text |
| JSON validation | JSON syntax and duplicate keys |
| Secret scanner | Redacted sample text; values never shown in report |
| SHA-256 fingerprint | Exact decoded UTF-8 text, not original file bytes |

ڕاپۆرت و دەقی تەکنیکی ڕێبەرەکان بە ئینگلیزین؛ ناو مێنیو و پوختەکانی ڕاپۆرت سێ زمان پشتگیری دەکەن.

## Privacy and scope

- Offline means analysis on the bot server, after Telegram delivery. It is not processing on your phone; Telegram still handles the message.
- In optional generative mode, the sanitized question and file text are sent to the official Gemini API. Free-tier content may be used to improve Google products and may be reviewed by humans. Do not submit sensitive, confidential, or personal information. Redaction is best-effort. Leave GEMINI_API_KEY unset to use local tools and guides only.
- /new clears the bot's RAM, not messages already stored by Telegram or the AI provider.
- The local checks are heuristic and bounded; they do NOT certify security, inspect live targets, execute files, access cameras, or implement C2.
- Phishing-awareness practice uses clearly labeled fictional text and does not collect credentials.
- Reports exclude raw submitted text and detected values; reports still include line positions and a hash. Do not share them indiscriminately.
- SQLite persists between restarts only if its path is on persistent storage. If you have a Render persistent disk, set DATABASE_PATH to a path on that mounted disk and ensure runtime write permission. Without a disk, deploys may reset historical counters.
- Daily request budget defaults to 10 requests; MAX_OUTPUT_TOKENS defaults to 5000. This is a count/token cap, not a guaranteed monetary budget.
- Authority comes from the fixed Telegram numeric user ID, not the display name or username. Keep the owner's Telegram account protected.

## Structure
```
CyberMind_Free/
├── bot.py             # Telegram menu, authorization, AI, stats, health
├── audit.py           # Eight local analysis tools and reporting
├── knowledge.py       # Ten offline defensive playbooks
├── tests.py           # Unit and integration-style local tests
├── Dockerfile
├── requirements.txt
├── render.yaml
├── .env.example
├── .gitignore
├── .dockerignore
├── .github/workflows/tests.yml
└── TEST_RESULTS.txt
```

## Tests
```sh
python -m pip install -r requirements.txt
python -m unittest -v tests
```

20 automated tests passed in the build environment. The Telegram/Gemini calls are mocked; the health endpoint was tested locally. Actual deployment, API access, and Telegram connectivity have not been verified. See TEST_RESULTS.txt.

## Technical references
- https://ai.google.dev/gemini-api/docs/pricing
- https://ai.google.dev/gemini-api/terms
- https://ai.google.dev/gemini-api/docs/api-key
- https://ai.google.dev/api/generate-content
- https://render.com/docs/web-services
- https://render.com/docs/disks
- https://cheatsheetseries.owasp.org/
- https://man.openbsd.org/sshd_config
- https://docs.python.org/3/library/subprocess.html#security-considerations
- https://docs.python.org/3/library/pickle.html
- https://csrc.nist.gov/pubs/sp/800/61/r3/final
