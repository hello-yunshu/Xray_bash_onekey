#!/usr/bin/env python3
"""Round-4 shortcut harness: reproduce and then verify the detail-page ? and L keys.

Usage: r4_shortcuts.py CONTAINER OUT_DIR SCENARIO

The driver is the round-3 MenuPTY (same terminal size handling, same prompt
tokens) so a "before" and an "after" transcript are comparable byte for byte in
their control sequences. Only the disposable container is touched; the binary
under test is the frozen candidate mounted read-only at /opt/candidate/idleleo.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from r3_capture import MenuPTY  # noqa: E402  (shared driver, not a second one)

ZH_PROMPT = "选择操作 › ".encode()
EN_PROMPT = "Choose an action › ".encode()
ZH_CONFIRM = "操作确认".encode()
# The chooser lists every language by its native name, so "English" is the one
# token that identifies it in all six locales.
LANG_PAGE = b"English"
# Waiting on a prompt token is ambiguous: the help block and the language chooser
# both end on a pause whose prompt is the very same "Choose an action". These
# page tokens belong to one screen only, so a transition that returns to a page
# is proven by the page, not by a prompt the previous screen also printed.
USERS_PAGE_ZH = "列出用户".encode()
USERS_PAGE_EN = b"List users"
CERT_PAGE_ZH = "证书状态：".encode()
CERT_PAGE_EN = b"Certificate status"
CERT_MENU_ZH = "证书管理".encode()
CERT_MENU_EN = b"Menu \xe2\x80\xba Certificates"
HOME_EN = b"Exit"
HELP_ZH = "用法".encode()


def step(m: MenuPTY, keys: str, token: bytes | None, name: str, timeout: float = 45.0) -> None:
    m.send(keys)
    m.until(token, timeout)
    m.save(name)


# ---------------------------------------------------------------- reproduction
def repro_users_question(container: str, out: Path) -> None:
    """Users list advertises "? Help" but the loop only knows 0/q/b/back and A/S/U/R."""
    m = MenuPTY(container, out, "zh")
    try:
        m.until()
        step(m, "2", None, "repro-users-zh")
        m.send("?")
        m.drain(quiet=1.5, limit=20)
        m.save("repro-users-question-zh")
    finally:
        m.close()


def repro_users_language(container: str, out: Path) -> None:
    """Users list advertises "L Language"; the loop has no L case."""
    m = MenuPTY(container, out, "zh")
    try:
        m.until()
        step(m, "2", None, "repro-users-zh")
        m.send("L")
        m.drain(quiet=1.5, limit=20)
        m.save("repro-users-language-zh")
    finally:
        m.close()


def repro_cert_question(container: str, out: Path) -> None:
    """Certificate status is a read-only detail page whose footer is only "0 Return"."""
    m = MenuPTY(container, out, "zh")
    try:
        m.until()
        step(m, "4", None, "repro-cert-menu-zh")
        m.send("1")
        m.until(ZH_PROMPT, timeout=60)
        m.save("repro-cert-status-zh")
        m.send("?")
        m.drain(quiet=1.5, limit=20)
        m.save("repro-cert-status-question-zh")
    finally:
        m.close()


def repro_add_user_question(container: str, out: Path) -> None:
    """The add-user input page advertises "? Help" through menuShortcutRows."""
    m = MenuPTY(container, out, "en")
    try:
        m.until()
        step(m, "2", None, "repro-users-en")
        m.send("a")
        m.until(b"Enter the user name", timeout=60)
        m.save("repro-add-user-input-en")
        m.send("?")
        m.drain(quiet=1.5, limit=20)
        m.save("repro-add-user-question-en")
    finally:
        m.close()


# ------------------------------------------------------------------ verification
def verify_users_keys(container: str, out: Path) -> None:
    """? shows page help and returns to the same users page; L switches language
    in place and keeps the operator on the same task page."""
    m = MenuPTY(container, out, "zh")
    try:
        m.until()
        m.send("2")
        m.until(USERS_PAGE_ZH, timeout=60)
        m.save("verify-users-zh")
        m.send("?")
        m.until(HELP_ZH, timeout=30)
        m.save("verify-users-help-zh")
        m.send("0")
        m.until(USERS_PAGE_ZH, timeout=30)
        m.save("verify-users-help-return-zh")
        m.send("L")
        m.until(LANG_PAGE, timeout=30)
        m.save("verify-users-language-zh")
        m.send("2")
        m.drain(quiet=1.2, limit=20)
        m.save("verify-users-language-saved-zh")
        m.send("0")
        m.until(USERS_PAGE_EN, timeout=60)
        m.save("verify-users-after-language-en")
        m.send("0")
        m.until(HOME_EN, timeout=30)
        m.save("verify-users-after-language-back-en")
    finally:
        m.close()


def verify_cert_detail_keys(container: str, out: Path) -> None:
    """The read-only certificate page answers ? and L without leaving the page,
    and 0 goes back to the certificate menu, not to the user list."""
    m = MenuPTY(container, out, "zh")
    try:
        m.until()
        m.send("4")
        m.until(CERT_MENU_ZH, timeout=60)
        m.save("verify-cert-menu-zh")
        m.send("1")
        m.until(CERT_PAGE_ZH, timeout=60)
        m.save("verify-cert-status-zh")
        m.send("?")
        m.until(HELP_ZH, timeout=30)
        m.save("verify-cert-status-help-zh")
        # The help block ends on the same "0 back" pause the main menu uses, so
        # the page is repainted only after that key is pressed.
        m.send("0")
        m.until(CERT_PAGE_ZH, timeout=30)
        m.save("verify-cert-status-help-return-zh")
        m.send("x")
        # An invalid key only reprints the prompt under the page it is already
        # on, so the page token is right and a repaint token would never arrive.
        m.until(ZH_PROMPT, timeout=30)
        m.save("verify-cert-status-invalid-zh")
        m.send("L")
        m.until(LANG_PAGE, timeout=30)
        m.save("verify-cert-status-language-zh")
        m.send("2")
        m.drain(quiet=1.2, limit=20)
        m.save("verify-cert-status-language-saved-zh")
        m.send("0")
        m.until(CERT_PAGE_EN, timeout=60)
        m.save("verify-cert-status-after-language-en")
        m.send("0")
        m.until(CERT_MENU_EN, timeout=30)
        m.save("verify-cert-menu-return-en")
    finally:
        m.close()


def verify_result_keys(container: str, out: Path) -> None:
    """A result page keeps its follow-up options and gains ? / L without a write."""
    m = MenuPTY(container, out, "en")
    try:
        m.until()
        m.send("1")
        m.until(EN_PROMPT, timeout=60)
        m.send("4")
        m.until(b"public port", timeout=30)
        m.send("8443")
        m.until(b"Confirm", timeout=120)
        m.send("1")
        m.until(b"Committed", timeout=600)
        m.save("verify-result-apply-en")
        m.send("?")
        m.until(b"Usage", timeout=30)
        m.save("verify-result-help-en")
        m.send("0")
        m.until(b"Committed", timeout=30)
        m.save("verify-result-page-return-en")
        m.send("L")
        m.until(LANG_PAGE, timeout=30)
        m.save("verify-result-language-en")
    finally:
        m.close()


def verify_input_page_keys(container: str, out: Path) -> None:
    """The add-user name field advertises "? Help" and "L Language" as well.

    Before the fix `?` was taken as the name itself, so a page that promised
    help silently accepted a user called "?". This walks the page: help, back
    to the field, language switch in place, then cancel — and asserts the config
    was not written, because a cancelled input page must not create a user.
    """
    sha = lambda: subprocess.run(
        ["docker", "exec", container, "sha256sum", "/etc/idleleo/conf/xray/config.json"],
        capture_output=True, text=True).stdout.split()[0]
    name_prompt_zh = "输入用户名称".encode()
    name_prompt_en = b"Enter the user name"
    before = sha()
    m = MenuPTY(container, out, "zh")
    try:
        m.until()
        step(m, "2", None, "input-users-zh")
        m.send("2")
        m.until(name_prompt_zh, timeout=60)
        m.save("input-page-zh")
        m.send("?")
        m.drain(quiet=1.5, limit=20)
        m.save("input-page-help-zh")
        # The help block ends on the shared "0 back" pause; the field is
        # repainted only after that key, still empty.
        m.send("0")
        m.until(name_prompt_zh, timeout=30)
        m.save("input-page-help-return-zh")
        m.send("L")
        m.until(LANG_PAGE, timeout=30)
        m.save("input-page-language-zh")
        m.send("2")
        m.drain(quiet=1.2, limit=20)
        m.save("input-page-language-saved-zh")
        m.send("0")
        m.until(name_prompt_en, timeout=60)
        m.save("input-page-after-language-en")
        # A cancel prints the "no changes" frame and pauses on it, so the
        # pause is its own frame and the parent page needs one more key.
        m.send("0")
        m.until(EN_PROMPT, timeout=60)
        m.save("input-page-cancel-en")
        m.send("0")
        m.until(USERS_PAGE_EN, timeout=30)
        m.save("input-page-after-cancel-en")
    finally:
        m.close()
    after = sha()
    (out / "input-page-zero-write.txt").write_text(
        f"config_sha_before_cancelled_input={before}\n"
        f"config_sha_after_cancelled_input={after}\n"
        f"identical={'yes' if before == after else 'no'}\n")
    print(f"input page zero-write identical={before == after}")


def verify_readonly_zero_write(container: str, out: Path) -> None:
    """Help/language on the read-only certificate page must not touch the config."""
    sha = lambda: subprocess.run(
        ["docker", "exec", container, "sha256sum", "/etc/idleleo/conf/xray/config.json"],
        capture_output=True, text=True).stdout.split()[0]
    before = sha()
    m = MenuPTY(container, out, "zh")
    try:
        m.until()
        m.send("4")
        m.until(CERT_MENU_ZH, timeout=60)
        m.save("zero-cert-menu-zh")
        m.send("1")
        m.until(CERT_PAGE_ZH, timeout=60)
        m.send("?")
        m.until(HELP_ZH, timeout=30)
        m.save("zero-cert-status-help-zh")
        m.send("0")
        m.until(CERT_PAGE_ZH, timeout=30)
        m.send("L")
        m.until(LANG_PAGE, timeout=30)
        m.send("2")
        m.drain(quiet=1.2, limit=20)
        m.save("zero-cert-status-language-saved-zh")
        m.send("0")
        m.until(CERT_PAGE_EN, timeout=60)
        m.save("zero-cert-status-after-language-en")
        m.send("0")
        m.until(CERT_MENU_EN, timeout=30)
        m.save("zero-cert-menu-return-en")
    finally:
        m.close()
    after = sha()
    (out / "zero-write.txt").write_text(
        f"config_sha_before_help_and_language={before}\n"
        f"config_sha_after_help_and_language={after}\n"
        f"identical={'yes' if before == after else 'no'}\n")
    print(f"zero-write identical={before == after}")


SCENARIOS = {
    "repro-users-question": repro_users_question,
    "repro-users-language": repro_users_language,
    "repro-cert-question": repro_cert_question,
    "repro-add-user-question": repro_add_user_question,
    "verify-users-keys": verify_users_keys,
    "verify-cert-detail-keys": verify_cert_detail_keys,
    "verify-result-keys": verify_result_keys,
    "verify-input-page-keys": verify_input_page_keys,
    "verify-zero-write": verify_readonly_zero_write,
}


def main() -> int:
    if len(sys.argv) != 4 or sys.argv[3] not in SCENARIOS:
        raise SystemExit("usage: r4_shortcuts.py CONTAINER OUT_DIR {%s}" % ",".join(SCENARIOS))
    container, output, name = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    output.mkdir(parents=True, exist_ok=True)
    SCENARIOS[name](container, output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
