import re
import sys
import time
from pathlib import Path

sys.path.insert(0, "<sanitized-host-path>")
from r109_pty import MenuPTY

OUT = Path("<sanitized-host-path>/r109-cancel-matrix")
OUT.mkdir(parents=True, exist_ok=True)
CLEAR = b"\x1b[2J"
ANSI = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")
PROMPT = {"zh": "选择操作", "en": "Choose an action", "fr": "Choisissez une action", "fa": "یک گزینه انتخاب کنید", "ru": "Выберите действие", "ko": "작업을 선택하세요"}
ADD_PROMPT = {"zh": "输入用户名称", "en": "Enter the user name", "fr": "Saisissez le nom", "fa": "نام کاربر", "ru": "Введите имя", "ko": "사용자 이름"}
CANCEL = {"zh": "已取消", "en": "Cancelled", "fr": "Annulé", "fa": "لغو شد", "ru": "Отменено", "ko": "취소"}


def text(raw):
    return ANSI.sub(b"", raw).decode("utf-8", "replace").replace("\r", "")


import os
only = os.environ.get("R109_LANGS", "zh,en,fr,fa,ru,ko").split(",")
for lang in only:
    for cols in (40, 80):
        if lang == "zh" and Path(f"<sanitized-host-path>/r109-cancel-matrix/result-cancel-zh-{cols}.pty.log").exists():
            continue
        name = f"result-cancel-{lang}-{cols}"
        m = MenuPTY("idleleo-r34-visual", OUT, lang, cols, 24)
        try:
            deadline = time.time() + 90
            while time.time() < deadline:
                m.drain(quiet=0.5, limit=8)
                if PROMPT[lang] in text(bytes(m.transcript)):
                    break
            m.send("2")
            deadline = time.time() + 90
            start = len(m.transcript)
            while time.time() < deadline:
                m.drain(quiet=0.5, limit=8)
                if PROMPT[lang] in text(bytes(m.transcript)[start:]):
                    break
            m.send("a")
            deadline = time.time() + 120
            start = len(m.transcript)
            while time.time() < deadline:
                m.drain(quiet=0.5, limit=8)
                if ADD_PROMPT[lang].lower() in text(bytes(m.transcript)[start:]).lower():
                    break
            else:
                raise TimeoutError(name + " add prompt")
            m.send("0")
            deadline = time.time() + 90
            start = len(m.transcript)
            while time.time() < deadline:
                m.drain(quiet=0.5, limit=8)
                if CANCEL[lang].lower() in text(bytes(m.transcript)[start:]).lower():
                    m.drain(quiet=0.5, limit=8)
                    break
            else:
                raise TimeoutError(name + " cancel result")
            raw = bytes(m.transcript)
            frame = raw[raw.rfind(CLEAR):] if CLEAR in raw else raw
            (OUT / f"{name}.pty.log").write_bytes(frame)
            print("SHOT", name, len(frame), "lines", len(text(frame).splitlines()), flush=True)
        finally:
            m.close()
