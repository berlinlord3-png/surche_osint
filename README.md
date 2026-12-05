# 0xSurchi · CYBERMIND ELITE
Private owner + invitation-only assistants for authorized defensive cybersecurity and IT.

## وەشانی 3

- سڵاو سەرۆک 👑؛ مێنیوی کوردی، عەرەبی، ئینگلیزی.
- خاوەن: Telegram ID **5583813672**. پشتگیری @sura_russ.
- 4 مۆدێلی هەڵبژێردراو: Gemini 3.8 Flash، Gemini 3.1 Flash-Lite، GPT-OSS 120B و GPT-OSS 20B (Groq).
- 10 بەشی کاری AI، 8 ئامرازی پشکنینی ناوخۆیی، 10 ڕێبەری بەرگری و ڕاپۆرتی Markdown.
- کلیلەکانی یەکجار بەکارهێنان، مۆڵەتی مهمان، ڕاپۆرت و بیرگەی جیاواز، پانێلی خاوەن.
- /setup: ڕێنمایی و لینکە فەرمییەکان و ڤیدیۆی YouTube ـی Gemini API.
- ئامرازە ناوخۆییەکان بەبێ API کار دەکەن.

## نوێکردنەوەی هەمان سێرڤەری Render

سێرڤەرێکی نوێ دروست مەکە. پلانی پارەدراوی ئێستات بپارێزە.

1. ZIP بکەرەوە؛ فایلەکانی ناو CyberMind_Elite بخەرە root ـی هەمان repository. ئەمانە هەمیشە پێکەوە نوێ بکەرەوە: bot.py، access.py (نوێ)، Dockerfile، tests.py، README.md، TEST_RESULTS.txt. فایلەکانی audit.py، knowledge.py و requirements.txt هەمان وەشانن.
2. BOT_TOKEN ـی ئێستا لە Environment بهێڵەوە. تۆکن لە کۆدی GitHub دانەنراوە. ئەگەر تۆکنێک ئاشکرابووە، بگۆڕە.
3. بە خۆڕایی، هیچ کلیلێکی AI مەدەنێ و /tools و /guides بەکاربهێنە. بۆ گفتوگۆی Generative AI تەنیا ئەگەر مەرجەکانی دابینکەر دەپارێزیت، GEMINI_API_KEY و/یان GROQ_API_KEY ـی Free Tier ـی بێ Billing لە هەمان Service → Environment دابنێ. لە /setup فێرکاری هەیە.
4. Runtime: Docker؛ Dockerfile Path: ./Dockerfile؛ Health Check: /healthz؛ Root Directory بەتاڵ.
5. Manual Deploy → Deploy latest commit. یەک instance بە هەمان تۆکن. ئەگەر وەشانی کۆن و نوێ هەمان کات چالاک بن، Telegram polling conflict ڕوودەدات.
6. لە چاتی بۆت /start بکە.
7. render.yaml تەنیا نموونەی Blueprint ـە. بۆ نوێکردنەوەی سێرڤەری ئێستا دوبارە Blueprint دروست مەکە.

## بەشی کلیل و بەکارهێنەران

| فرمان | کار |
|---|---|
| /invite | خاوەن کلیلی ئامراز و ڕێبەر دروست دەکات |
| /invite_ai | خاوەن کلیلی AI بۆ کەسی مۆڵەتپێدراوی 18+ دروست دەکات (دوای پشتڕاستکردنەوە) |
| /join CODE | مهمان کلیل چالاک دەکات |
| /guests | خاوەن ئایدی و سنووری مۆڵەتی مهمانان دەبینێت |
| /revoke ID | خاوەن مۆڵەتی مهمانێک لادەبات |
| /revoke_codes | خاوەن کلیلە بەکارنەهاتووەکان هەڵدەوەشێنێتەوە |
| /stats | پانێلی خاوەن؛ مهمان تەنیا سنووری خۆی |
| /setup | خاوەن ڕێنمایی و لینکەکانی ڕێکخستن دەبینێت |
| /privacy | سیاسەتی داتا و پشتڕاستکردنەوە |
| /new | پاککردنەوەی بیرگە و ڕاپۆرتی خۆت |
| /tools, /guides, /report | پشکنین و ڕێبەر و ڕاپۆرت |

- Invite expires in 24 hours, one redemption per code, guest membership lasts 30 days. Up to 50 active guests; up to 100 outstanding invites. The guest's numeric Telegram ID is bound on redemption; keep each unused code private.
- Raw codes are shown once to the administrator and redeemed in private chat; only SHA-256 digests are kept in SQLite. The bot attempts to delete redeemed code messages. Telegram may retain chat data.
- Local invites do not grant remote AI. For AI invitations, the owner must know the recipient is eligible under service terms (including age 18+, allowed location and authorized use). To upgrade existing local access, revoke the membership first and create a new AI invite. Never use invites to bypass provider limits. No administrative privilege is granted to guests.
- Shared default AI requests: 20 per UTC day total, 3 per guest per UTC day, and provider quotas may be lower. Change DAILY_REQUESTS and GUEST_DAILY_REQUESTS in Environment within configured limits. No automatic paid fallback. On quota exhaustion, use local tools.
- The database tracks authorized IDs, expiry, hashed invitations and aggregate counts; not raw conversation content. Conversation history/language/tool/report are isolated in RAM by Telegram ID and cleared on /new; AI consent is per temporary session and resets on provider change.
- **Persistence:** data/cybermind.sqlite3 is on the default ephemeral container filesystem. Deploy/restarts may erase invitations and metrics. If your existing service already has persistent storage, set DATABASE_PATH to a writable mounted path, e.g. /var/data/cybermind.sqlite3. A new disk may cost extra; do not purchase one unless intended. The bot does not create a disk or upgrade a plan.

## AI and fee policy

Model menu:
- gemini-3.8-flash
- gemini-3.1-flash-lite
- openai/gpt-oss-120b
- openai/gpt-oss-20b

The Gemini and Groq providers have limited free tiers, but a valid provider key is still required. Their services require provider eligibility, including age 18+; do not enable AI access where the user is ineligible. Keep the cloud project on its unbilled Free tier. The bot cannot verify billing status. Deactivates cloud calls when the selected provider key is absent, stops on quota, never automatically switches providers. No search grounding, remote tools, account harvesting, command execution, web scanning, covert capture, phishing pages, or C2.

AI questions and text files are processed by the selected external provider; free-tier data policies apply, and Google may use submitted content to improve services. Consent is requested before the first cloud call and when changing providers. Local /tools and /guides do not communicate with the AI provider. The bot's privacy warning is not repeated on every ordinary reply. Redaction is best-effort; do not submit confidential data or actual credentials. Do not paste API credentials into Telegram messages. Provider keys belong in Render Environment only. /new does not delete already stored Telegram/provider messages.

## Sources and tutorial
- https://aistudio.google.com/apikey
- https://www.youtube.com/watch?v=T1BTyo1A4Ww — Get started developing with Gemini API
- https://ai.google.dev/gemini-api/docs/api-key
- https://ai.google.dev/gemini-api/docs/pricing
- https://ai.google.dev/gemini-api/terms
- https://console.groq.com/docs/rate-limits
- https://console.groq.com/docs/billing-faqs
- https://console.groq.com/docs/legal/services-agreement
- https://console.groq.com/docs/quickstart
- https://render.com/docs/configure-environment-variables
- https://render.com/docs/disks

## Tests and structure
```
bot.py             Telegram interface + provider clients + guarded actions
access.py          invite database + quotas + isolated per-user state
audit.py           8 offline checks and reports
knowledge.py       10 defensive playbooks
tests.py           28 local automated tests
Dockerfile         copies all 4 production modules
requirements.txt   aiogram and aiohttp
TEST_RESULTS.txt   local test results
```
```bash
python -m pip install -r requirements.txt
python -m unittest -v tests
```
28 tests passed, including real aiogram dispatch with mocked Telegram I/O, invitation redemption/expiry, guest authorization, per-user state isolation, quotas, model request schemas, local file analysis, health check. No real Telegram, Gemini, Groq or Render deployment was performed; actual credentials, service network and provider quota remain unverified. Local audit heuristics are not a proof of security.
