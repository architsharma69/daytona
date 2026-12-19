# daytona
Daytona hackathon

## Setting up your API keys

Create a file named `.env` in the root of this repo, paste in the template below, and replace each
`paste-your-...` value with your own key. **Never commit `.env` or share your keys.** It is already
in `.gitignore`.

```env
# Qwen Cloud: home.qwencloud.com -> API Keys
QWEN_API_KEY=paste-your-qwen-key
QWEN_MODEL=qwen-plus
# Singapore endpoint. Change only if your console shows a different base URL.
QWEN_BASE_URL=https://dashscope-intl.aliyuncs.com/compatible-mode/v1

# Daytona: app.daytona.io -> API Keys -> Create API Key
DAYTONA_API_KEY=paste-your-daytona-key

# Nosana: deploy.nosana.com -> API key (starts with nos_)
NOSANA_API_KEY=paste-your-nosana-key
NOSANA_BASE_URL=https://inference.nosana.com/v1
# Use the model name shown in your Nosana dashboard or deployment
NOSANA_MODEL=
```

Then check your setup from the repo root:

```bash
pip install -r requirements.txt
python hacksprint-starter/00_check_setup.py
```

## Organiser starter kit

The organisers' sponsor examples are in [`hacksprint-starter/`](hacksprint-starter/), unchanged from
https://github.com/TeckTinkerere/hacksprint-sg-starter, for reference.
