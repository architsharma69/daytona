# HackSprint SG starter kit ðŸŽ„

Beginner-friendly starter code for **Daytona HackSprint Singapore: End of Year Hack** (19 Dec 2026),
hosted by AI Builders with NUS StartIT (NUS Computing Technopreneurship Society). One tiny working example per sponsor, plus a combo that joins them.

> New to coding? Follow the steps in order. Each script is short and has comments.

## 1. Get your credits

| Sponsor | Claim |
|---|---|
| Daytona | https://qr.mohdaslam.dev/r/hs-daytona |
| Nosana | https://qr.mohdaslam.dev/r/hs-nosana |
| Qwen Cloud | https://qr.mohdaslam.dev/r/hs-qwen |
| Alook | alook.ai, code on the Alook credits slide |

## 2. Set up (5 minutes)

You need Python 3.10+ and Git. For Alook you also need Node.js 22.12+.

```bash
git clone https://github.com/TeckTinkerere/hacksprint-sg-starter.git
cd hacksprint-sg-starter
python -m venv .venv
# Windows:      .venv\Scripts\activate
# Mac / Linux:  source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # Windows: copy .env.example .env
```

Open `.env` and paste your keys. **Never commit `.env` or share your keys.**

```bash
python 00_check_setup.py
```

## 3. Try each sponsor

| Step | File | What it does |
|---|---|---|
| 1 | `01_qwen_hello.py` | Ask a Qwen model a question |
| 2 | `02_daytona_run_code.py` | Run Python in a safe Daytona sandbox |
| 3 | `03_nosana_chat.py` | Chat with an open model on Nosana GPUs |
| 4 | `04_alook.md` | Start Alook and build your agent team |
| 5 | `05_combo_code_runner.py` | Qwen writes code, Daytona runs it, Nosana explains |

```bash
python 01_qwen_hello.py "Give me 3 hackathon ideas about food waste"
python 05_combo_code_runner.py "What is the 30th Fibonacci number?"
```

## 4. Pick an idea

See [IDEAS.md](IDEAS.md). Teams that use more sponsors well stand out to judges.

## Troubleshooting

- **`[missing] ..._API_KEY`**: paste that key into `.env`.
- **401 / unauthorized**: the key is wrong or has no credits yet. Check you redeemed your credits.
- **Qwen model not found**: change `QWEN_MODEL` in `.env` to a model listed in your Qwen Cloud console.
- **Nosana model not found**: set `NOSANA_MODEL` to the exact model name in your Nosana dashboard.
- **`pip` not found on Windows**: use `python -m pip install -r requirements.txt`.
- Still stuck? Ask a mentor or the host. That's what we're here for.

## Stay in the loop

AI Builders: Instagram & X [@theaibuilders](https://www.instagram.com/theaibuilders/) · [LinkedIn](https://www.linkedin.com/company/theaibuilders) · [TikTok](https://www.tiktok.com/@theaibuildersdev) · [YouTube](https://www.youtube.com/@aibuildersdev) · Upcoming events: https://qr.mohdaslam.dev/r/aib-events

Not official sponsor code. Check each sponsor's docs for the latest details.
