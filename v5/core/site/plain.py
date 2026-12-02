"""Публичное приветствие: только текст, с режимом и полями в одном файле."""

from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from html import escape
import json
import re

TITLE_LIMIT = 120
TEXT_LIMIT = 1000
MAX_TEXT_BYTES = 8 * 1024
DEFAULT_TITLE = "Служебный узел"
DEFAULT_TEXT = "Этот узел используется для служебных сетевых задач и проверки доступности HTTP/HTTPS."
_DOCTYPE = b"<!doctype html>\n"
_MARK = _DOCTYPE + b"<!-- portal-text-v1 "
_SUFFIX = b" -->\n"
_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff]")


def normalize(title: str, text: str) -> tuple[str, str]:
    if not isinstance(title, str) or not isinstance(text, str):
        raise ValueError("Нужны заголовок и текст")
    title = title.strip()
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if (not 1 <= len(title) <= TITLE_LIMIT or not 1 <= len(text) <= TEXT_LIMIT
            or _CONTROLS.search(title) or _CONTROLS.search(text) or len(title.splitlines()) != 1
            or "\t" in title):
        raise ValueError(f"Заголовок: до {TITLE_LIMIT} символов в одну строку; текст: до {TEXT_LIMIT} символов")
    return title, text


def render(title: str, text: str) -> bytes:
    title, text = normalize(title, text)
    # Метаданные определяют режим только для точной копии штатного рендера.
    # Обычный загруженный HTML не содержит комментариев после фильтра.
    fields = json.dumps([title, text], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    heading, message = escape(title), escape(text)
    markup = f"""<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{heading}</title>
<style>body{{font:1rem/1.6 system-ui,sans-serif;background:#f5f6f8;color:#252832;margin:0;padding:clamp(1rem,6vw,4rem)}}
main{{max-width:36rem;margin:12vh auto 0;overflow-wrap:anywhere}}h1{{font-size:clamp(1.5rem,5vw,2rem);line-height:1.2}}
p{{white-space:pre-wrap}}</style></head>
<body><main><h1>{heading}</h1>
<p>{message}</p>
</main></body></html>
"""
    return _MARK + b64encode(fields) + _SUFFIX + markup.encode("utf-8")


def fields(document: bytes) -> tuple[str, str] | None:
    if not document.startswith(_MARK):
        return None
    header = document.find(_SUFFIX, len(_MARK), len(_MARK) + MAX_TEXT_BYTES + len(_SUFFIX))
    if header < 0:
        return None
    try:
        raw = b64decode(document[len(_MARK):header], validate=True)
        values = json.loads(raw.decode("utf-8"))
        if not isinstance(values, list) or len(values) != 2 or render(*values) != document:
            return None
        return values[0], values[1]
    except (UnicodeError, ValueError, Base64Error, RecursionError):
        return None
