#!/usr/bin/env python3
"""Add K_CORE regression keys to the Go embedded i18n catalog.

Kept as a reproducible script so the catalog, key manifest and source hash can
be regenerated from one place. Run from the repository root:

    python3 docs/release/.../K_CORE/tools/add_i18n_keys.py
"""
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../../../../.."))
CATALOG = os.path.join(ROOT, "internal/i18n/catalog.json")
KEY_MANIFEST = os.path.join(ROOT, "i18n/go/catalog_keys.json")
sys.path.insert(0, os.path.join(ROOT, "i18n/tools"))
import translate_go as tg  # noqa: E402

LOCALES = ["en", "zh", "fr", "fa", "ru", "ko"]

# key -> (context, {locale: translation})
KEYS = {
    "cli.deps.usage": (
        "Go CLI deps command: usage line for check/install",
        {
            "en": "usage: idleleo deps check | install [--yes] [--container]",
            "zh": "用法：idleleo deps check | install [--yes] [--container]",
            "fr": "usage : idleleo deps check | install [--yes] [--container]",
            "fa": "استفاده: idleleo deps check | install [--yes] [--container]",
            "ru": "использование: idleleo deps check | install [--yes] [--container]",
            "ko": "사용법: idleleo deps check | install [--yes] [--container]",
        },
    ),
    "cli.deps.allPresent": (
        "Go CLI deps command: every required binary resolves",
        {
            "en": "all required dependencies are present",
            "zh": "所有必需依赖均已安装",
            "fr": "toutes les dépendances requises sont présentes",
            "fa": "همه وابستگی‌های مورد نیاز موجودند",
            "ru": "все необходимые зависимости на месте",
            "ko": "모든 필수 의존성이 설치되어 있습니다",
        },
    ),
    "cli.deps.missing": (
        "Go CLI deps command: listed missing binaries",
        {
            "en": "missing dependencies: %s",
            "zh": "缺少依赖：%s",
            "fr": "dépendances manquantes : %s",
            "fa": "وابستگی‌های ناقص: %s",
            "ru": "отсутствующие зависимости: %s",
            "ko": "누락된 의존성: %s",
        },
    ),
    "cli.deps.install.sandboxRefused": (
        "Go CLI deps install: sandbox root cannot run a host package manager",
        {
            "en": "deps install manages packages on the real host; it cannot run against a sandbox root",
            "zh": "deps install 在真实主机上管理软件包，不能在沙箱根目录中运行",
            "fr": "deps install gère les paquets sur l’hôte réel ; il ne peut pas s’exécuter sur une racine de bac à sable",
            "fa": "deps install بسته‌ها را روی میزبان واقعی مدیریت می‌کند؛ روی ریشه جعبه‌شنی اجرا نمی‌شود",
            "ru": "deps install управляет пакетами на реальном хосте; его нельзя запускать в корне песочницы",
            "ko": "deps install은 실제 호스트에서 패키지를 관리하며 샌드박스 루트에서는 실행할 수 없습니다",
        },
    ),
    "cli.deps.install.rootRequired": (
        "Go CLI deps install: non-root caller refused",
        {
            "en": "root is required to install packages",
            "zh": "安装软件包需要 root 权限",
            "fr": "root est requis pour installer des paquets",
            "fa": "نصب بسته‌ها نیازمند root است",
            "ru": "для установки пакетов нужен root",
            "ko": "패키지 설치에는 root 권한이 필요합니다",
        },
    ),
    "cli.deps.install.confirm": (
        "Go CLI deps install: explicit acknowledgement required",
        {
            "en": "pass --yes to acknowledge package installation",
            "zh": "传入 --yes 确认安装软件包",
            "fr": "indiquez --yes pour confirmer l’installation des paquets",
            "fa": "برای تأیید نصب بسته‌ها --yes را بدهید",
            "ru": "передайте --yes для подтверждения установки пакетов",
            "ko": "패키지 설치를 확인하려면 --yes를 전달하세요",
        },
    ),
    "cli.deps.install.unsupportedManager": (
        "Go CLI deps install: no detectable package manager",
        {
            "en": "no supported package manager was detected; install the required packages manually",
            "zh": "未检测到受支持的包管理器，请手动安装所需软件包",
            "fr": "aucun gestionnaire de paquets pris en charge n’a été détecté ; installez les paquets requis manuellement",
            "fa": "هیچ مدیر بسته پشتیبانی‌شده‌ای شناسایی نشد؛ بسته‌های مورد نیاز را دستی نصب کنید",
            "ru": "поддерживаемый менеджер пакетов не обнаружен; установите нужные пакеты вручную",
            "ko": "지원하는 패키지 관리자가 감지되지 않았습니다. 필요한 패키지를 수동으로 설치하세요",
        },
    ),
    "cli.deps.install.failed": (
        "Go CLI deps install: package manager returned failure",
        {
            "en": "dependency installation failed: %s",
            "zh": "依赖安装失败：%s",
            "fr": "échec de l’installation des dépendances : %s",
            "fa": "نصب وابستگی‌ها ناموفق بود: %s",
            "ru": "сбой установки зависимостей: %s",
            "ko": "의존성 설치 실패: %s",
        },
    ),
    "cli.help.deps": (
        "Go CLI deps help: what check and install do",
        {
            "en": "deps check lists missing required binaries without writing. deps install installs the whitelisted packages through the detected host package manager.",
            "zh": "deps check 只读列出缺失的必需二进制程序；deps install 通过检测到的主机包管理器安装白名单软件包。",
            "fr": "deps check liste les binaires requis manquants sans écrire. deps install installe les paquets de la liste blanche via le gestionnaire de paquets détecté.",
            "fa": "deps check باینری‌های مورد نیاز ناقص را بدون نوشتن فهرست می‌کند. deps install بسته‌های مجاز را از طریق مدیر بسته شناسایی‌شده نصب می‌کند.",
            "ru": "deps check перечисляет недостающие нужные бинарники без записи. deps install устанавливает пакеты из белого списка через найденный менеджер пакетов.",
            "ko": "deps check는 누락된 필수 바이너리를 변경 없이 나열합니다. deps install은 감지된 호스트 패키지 관리자를 통해 화이트리스트 패키지를 설치합니다.",
        },
    ),
    "cli.help.language": (
        "Go CLI language help: show and set subcommands",
        {
            "en": "language show prints the active locale. language set <locale> [--container] persists zh, en, fr, fa, ru, ko.",
            "zh": "language show 显示当前语言；language set <locale> [--container] 持久化 zh、en、fr、fa、ru、ko。",
            "fr": "language show affiche la locale active. language set <locale> [--container] enregistre zh, en, fr, fa, ru, ko.",
            "fa": "language show زبان فعلی را نمایش می‌دهد. language set <locale> [--container] زبان‌های zh, en, fr, fa, ru, ko را ذخیره می‌کند.",
            "ru": "language show выводит текущую локаль. language set <locale> [--container] сохраняет zh, en, fr, fa, ru, ko.",
            "ko": "language show는 현재 로케일을 표시합니다. language set <locale> [--container]는 zh, en, fr, fa, ru, ko를 저장합니다.",
        },
    ),
    "cli.help.uninstall": (
        "Go CLI uninstall help: keep/purge strategy",
        {
            "en": "uninstall removes Xray, Nginx, certificates and managed config. The default keeps the Nginx site config and preserved Xray config; --purge removes managed state as well.",
            "zh": "uninstall 移除 Xray、Nginx、证书和受管配置。默认保留 Nginx 站点配置和已保留的 Xray 配置；--purge 同时清除受管状态。",
            "fr": "uninstall supprime Xray, Nginx, les certificats et la configuration gérée. Par défaut, la configuration de site Nginx et la configuration Xray conservée sont gardées ; --purge supprime aussi l’état géré.",
            "fa": "uninstall، Xray، Nginx، گواهی‌نامه‌ها و پیکربندی مدیریت‌شده را حذف می‌کند. پیش‌فرض پیکربندی سایت Nginx و پیکربندی حفظ‌شده Xray را نگه می‌دارد؛ --purge وضعیت مدیریت‌شده را هم حذف می‌کند.",
            "ru": "uninstall удаляет Xray, Nginx, сертификаты и управляемую конфигурацию. По умолчанию конфигурация сайта Nginx и сохранённая конфигурация Xray остаются; --purge дополнительно удаляет управляемое состояние.",
            "ko": "uninstall은 Xray, Nginx, 인증서, 관리 config를 제거합니다. 기본값은 Nginx 사이트 config와 보존된 Xray config를 유지하며, --purge는 관리 상태도 제거합니다.",
        },
    ),
}


def source_digest(source, context):
    return tg.source_digest(source, context)


def main():
    with open(CATALOG, encoding="utf-8") as f:
        catalog = json.load(f)
    with open(KEY_MANIFEST, encoding="utf-8") as f:
        manifest = json.load(f)

    messages = catalog["messages"]
    for key, (context, translations) in KEYS.items():
        source = translations["en"]
        entry = messages.get(key)
        if entry is None:
            entry = {
                "source": source,
                "context": context,
                "translations": {loc: translations[loc] for loc in LOCALES},
                "reviewStatus": "unreviewed",
                "sourceHash": source_digest(source, context),
            }
            messages[key] = entry
        else:
            entry["translations"] = {loc: translations[loc] for loc in LOCALES}
            entry["sourceHash"] = source_digest(entry["source"], entry["context"])

    keys = manifest["keys"]
    for key in KEYS:
        if key not in keys:
            keys.append(key)
    keys.sort()

    with open(CATALOG, "w", encoding="utf-8") as f:
        json.dump(catalog, f, ensure_ascii=False, indent=2)
        f.write("\n")
    with open(KEY_MANIFEST, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"added {len(KEYS)} keys")


if __name__ == "__main__":
    main()
