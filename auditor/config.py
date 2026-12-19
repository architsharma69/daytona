"""Dev C: load .env and build the Qwen and Nosana clients (adapted from hacksprint-starter/common.py).

Keys stay in the environment. They are never logged, put in a prompt or returned to the UI.
Missing keys raise an error (not sys.exit) so the Streamlit app can show a message.
"""
import os

from dotenv import load_dotenv

load_dotenv()

QWEN_BASE_URL = os.getenv("QWEN_BASE_URL", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1")
QWEN_MODEL = os.getenv("QWEN_MODEL", "qwen-plus")
NOSANA_BASE_URL = os.getenv("NOSANA_BASE_URL", "https://inference.nosana.com/v1")
NOSANA_MODEL = os.getenv("NOSANA_MODEL", "").strip()

LLM_TIMEOUT = 60  # seconds per model call
LLM_RETRIES = 1


def _key(name: str) -> str | None:
    value = os.getenv(name, "").strip()
    return None if not value or value.startswith("paste-") else value


def qwen_client():
    from openai import OpenAI

    key = _key("QWEN_API_KEY")
    if not key:
        raise RuntimeError("QWEN_API_KEY is not set in .env")
    return OpenAI(api_key=key, base_url=QWEN_BASE_URL, timeout=LLM_TIMEOUT, max_retries=LLM_RETRIES)


def nosana_client():
    """The Nosana client, or None when Nosana isn't configured (the reviewer is optional)."""
    from openai import OpenAI

    key = _key("NOSANA_API_KEY")
    if not key or not NOSANA_MODEL:
        return None
    return OpenAI(api_key=key, base_url=NOSANA_BASE_URL, timeout=LLM_TIMEOUT, max_retries=LLM_RETRIES)
