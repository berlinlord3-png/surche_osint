# 0xSurchi · CYBERMIND SUITE 🛡️

**Owner-only cybersecurity and IT assistant — Render edition**

## تایبەتمەندییەکان

- بۆتەکە تەنیا بۆ خاوەنی ئایدی **5583813672** ـە، لە چاتی تایبەتی. هیچ کلیلی خاوەن یان /unlock پێویست نییە.
- پشتگیری: **@sura_russ** (دوگمەی ڕاستەوخۆ لە مێنیو).
- مێنیوی کوردی، عەرەبی، ئینگلیزی؛ Claude Opus 5.5 / Sonnet 5.5؛ 10 بەشی AI.
- 8 ئامرازی پشکنینی ناوخۆیی و 10 ڕێبەری بەرگری و IT، بێ API ـی AI.
- ڕاپۆرتی Markdown ـی پشکنین: پلەی گرنگی، شوێنی هێڵ، ڕێنمایی چاککردنەوە، سەرچاوە و SHA-256.
- ئاماری ژمارەی داواکاری، توکنی AI، پشکنینی ناوخۆیی و هەوڵی چوونەژوورەوەی نامۆڵەتپێدراو؛ SQLite تەنیا ئامار تۆمار دەکات.
- بیرگەی کاتی گفتوگۆ و ڕاپۆرت لە RAM؛ /new بۆ پاککردنەوە.
- Docker و healthcheck، تاقیکردنەوەی خۆکار، GitHub Actions.

## دەستپێکردن لە Render ـی ئێستا

1. ZIP ـەکە بکەرەوە و **هەموو فایلەکانی ناو CyberMind_Suite** بخەرە ناو root ـی repository ـەکەت (لەوانە bot.py, audit.py, knowledge.py, Dockerfile و requirements.txt). تەنیا bot.py بەس نییە. فایلە کۆنەکانی کامێرا/C2 مەهێڵەوە.
2. لە BotFather تۆکنی ئاشکرا بگۆڕە. لە Render > Service > Environment ناوی **BOT_TOKEN** و تۆکنی نوێ دابنێ.
3. بۆ AI، **ANTHROPIC_API_KEY** دابنێ لە هەمان بەش. بەرگری و پشکنینی ناوخۆیی بێ ئەم کلیلەش کار دەکەن.
4. هەمان Web Service ـی Docker بەکاربهێنە. Health Check Path = **/healthz**. PORT لەلایەن Render دانرێت.
5. Manual Deploy > Deploy latest commit. تەنیا یەک instance بە هەمان تۆکن.
6. بە ئەکاونتی ئایدی 5583813672 لە چاتی بۆت **/start** بنێرە.

**گرنگ:** تۆکن لە کۆدی GitHub دانەنراوە. هیچ .env ـێکی ڕاستەقینەش upload مەکە. Render ـی پارەدراو هاوستینگ دابین دەکات؛ خەرجی Claude API جیاوازە.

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
- In AI mode the sanitized question and file text are sent to the official Anthropic API. Redaction is best-effort; do not submit real secrets or personal data.
- /new clears the bot's RAM, not messages already stored by Telegram or the AI provider.
- The local checks are heuristic and bounded; they do NOT certify security, inspect live targets, execute files, access cameras, or implement C2.
- Phishing-awareness practice uses clearly labeled fictional text and does not collect credentials.
- Reports exclude raw submitted text and detected values; reports still include line positions and a hash. Do not share them indiscriminately.
- SQLite persists between restarts only if its path is on persistent storage. If you have a Render persistent disk, set DATABASE_PATH to a path on that mounted disk and ensure runtime write permission. Without a disk, deploys may reset historical counters.
- Daily request budget defaults to 40 requests; MAX_OUTPUT_TOKENS defaults to 5000. This is a count/token cap, not a guaranteed monetary budget.
- Authority comes from the fixed Telegram numeric user ID, not the display name or username. Keep the owner's Telegram account protected.

## Structure
```
CyberMind_Suite/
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

19 automated tests passed in the build environment. The Telegram/Claude calls are mocked; the health endpoint was tested locally. Actual deployment, API access, and Telegram connectivity have not been verified. See TEST_RESULTS.txt.

## Technical references
- https://platform.claude.com/docs/en/models/overview
- https://render.com/docs/web-services
- https://render.com/docs/disks
- https://cheatsheetseries.owasp.org/
- https://man.openbsd.org/sshd_config
- https://docs.python.org/3/library/subprocess.html#security-considerations
- https://docs.python.org/3/library/pickle.html
- https://csrc.nist.gov/pubs/sp/800/61/r3/final
