#!/usr/bin/env python3
"""Localize the argument-validation messages the round-3 ledger left in English.

Scope rule, applied one literal at a time against the round-3 allowlist:

* A message the operator reads while fixing a malformed command, with no test
  pinning its wording and no machine consumer, becomes a catalog key. The
  English source stays byte-identical, so the default locale and any log grep
  keep working.
* Anything the parity suite asserts (`unknown flag`, `stats query requires root`,
  `runtime config is not valid JSON`, `stats query failed*`, `qrencode is not
  installed`, `no Go release channel …`, `invalid --timeout`), plus key=value
  rows, JSON fields, copyable commands and external-command text, stays exactly
  as it is and remains in the allowlist with its reason.

No Go source is patched here: every one of these strings reaches the operator
through `fail()` in internal/cli/cli.go, which looks the text up in
usageMessageKeys and falls back to the verbatim message. That keeps the English
literal as the stable identifier the core emits and the tests compare.

Every key is written with reviewStatus=unreviewed: the translations are authored
by the implementer, not signed off by a native reviewer.
"""
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
CATALOG = os.path.join(ROOT, "internal/i18n/catalog.json")
MANIFEST = os.path.join(ROOT, "i18n/go/catalog_keys.json")
LANGS = ("en", "zh", "fr", "fa", "ru", "ko")

# key: (source, context, {lang: text})
ENTRIES = {
    "cli.usage.mustBeInteger": (
        "%s must be an integer",
        "Go CLI argument validation: a flag that takes a port or index received a non-integer.",
        {
            "en": "%s must be an integer",
            "zh": "%s 必须是整数",
            "fr": "%s doit être un entier",
            "fa": "%s باید عدد صحیح باشد",
            "ru": "%s должен быть целым числом",
            "ko": "%s은(는) 정수여야 합니다",
        },
    ),
    "cli.usage.overwrite": (
        "refusing to overwrite existing file (use --force)",
        "Go CLI argument validation: an output path already exists and --force was not given.",
        {
            "en": "refusing to overwrite existing file (use --force)",
            "zh": "拒绝覆盖已存在的文件（使用 --force）",
            "fr": "refus d’écraser un fichier existant (utilisez --force)",
            "fa": "از بازنویسی فایل موجود خودداری شد (از --force استفاده کنید)",
            "ru": "отказ перезаписывать существующий файл (используйте --force)",
            "ko": "기존 파일 덮어쓰기를 거부합니다(--force 사용)",
        },
    ),
    "cli.usage.fromConfigConflict": (
        "cannot combine --from-config with %s; adoption preserves the existing values",
        "Go CLI argument validation: --from-config was combined with a value flag it cannot carry.",
        {
            "en": "cannot combine --from-config with %s; adoption preserves the existing values",
            "zh": "不能与 --from-config 同时使用 %s；采纳配置时会保留现有值",
            "fr": "impossible de combiner --from-config avec %s ; l’adoption conserve les valeurs existantes",
            "fa": "--from-config را نمی‌توان با %s ترکیب کرد؛ پذیرش، مقادیر موجود را حفظ می‌کند",
            "ru": "нельзя сочетать --from-config с %s; при принятии сохраняются существующие значения",
            "ko": "--from-config와 %s을(를) 함께 사용할 수 없습니다. 기존 값은 유지됩니다",
        },
    ),
    "cli.usage.privateKeyEmpty": (
        "--private-key-file: file is empty",
        "Go CLI argument validation: the key file handed to --private-key-file has no bytes.",
        {
            "en": "--private-key-file: file is empty",
            "zh": "--private-key-file：文件为空",
            "fr": "--private-key-file : le fichier est vide",
            "fa": "--private-key-file: فایل خالی است",
            "ru": "--private-key-file: файл пуст",
            "ko": "--private-key-file: 파일이 비어 있습니다",
        },
    ),
    "cli.usage.privateKeyTooLarge": (
        "--private-key-file: file exceeds 4096 bytes",
        "Go CLI argument validation: the key file handed to --private-key-file is larger than the supported size.",
        {
            "en": "--private-key-file: file exceeds 4096 bytes",
            "zh": "--private-key-file：文件超过 4096 字节",
            "fr": "--private-key-file : le fichier dépasse 4096 octets",
            "fa": "--private-key-file: فایل از 4096 بایت بیشتر است",
            "ru": "--private-key-file: файл превышает 4096 байт",
            "ko": "--private-key-file: 파일이 4096바이트를 초과합니다",
        },
    ),
    "cli.usage.privateKeyMutual": (
        "--private-key and --private-key-file are mutually exclusive",
        "Go CLI argument validation: both key sources were given at once.",
        {
            "en": "--private-key and --private-key-file are mutually exclusive",
            "zh": "--private-key 与 --private-key-file 互斥",
            "fr": "--private-key et --private-key-file s’excluent mutuellement",
            "fa": "--private-key و --private-key-file ناسازگارند",
            "ru": "--private-key и --private-key-file взаимоисключающие",
            "ko": "--private-key와 --private-key-file은(는) 함께 사용할 수 없습니다",
        },
    ),
    "cli.usage.qrJSON": (
        "--qr prints a terminal QR code and cannot be combined with --json",
        "Go CLI argument validation: a terminal QR and a JSON document cannot share one stdout.",
        {
            "en": "--qr prints a terminal QR code and cannot be combined with --json",
            "zh": "--qr 会在终端打印二维码，不能与 --json 一起使用",
            "fr": "--qr affiche un QR code dans le terminal et ne peut pas être combiné avec --json",
            "fa": "--qr کد QR را در ترمینال چاپ می‌کند و با --json ترکیب نمی‌شود",
            "ru": "--qr выводит QR-код в терминал и не сочетается с --json",
            "ko": "--qr은(는) 터미널에 QR 코드를 출력하므로 --json과 함께 쓸 수 없습니다",
        },
    ),
    "cli.usage.relayTarget": (
        "relay --target must be host:port",
        "Go CLI argument validation: the relay backend target is not host:port.",
        {
            "en": "relay --target must be host:port",
            "zh": "relay --target 必须是 host:port",
            "fr": "relay --target doit être host:port",
            "fa": "relay --target باید host:port باشد",
            "ru": "relay --target должен быть host:port",
            "ko": "relay --target은(는) host:port 형식이어야 합니다",
        },
    ),
    "cli.usage.apiRealRootService": (
        "enabling the API on a real root requires --service so the service loads it",
        "Go CLI argument validation: the API was enabled on a real root without a service reload path.",
        {
            "en": "enabling the API on a real root requires --service so the service loads it",
            "zh": "在真实根目录启用 API 需要 --service，以便服务加载它",
            "fr": "activer l’API sur une racine réelle exige --service pour que le service la charge",
            "fa": "فعال‌سازی API روی روت واقعی به --service نیاز دارد تا سرویس آن را بارگذاری کند",
            "ru": "включение API на реальном корне требует --service, чтобы служба его загрузила",
            "ko": "실제 루트에서 API를 사용하려면 서비스가 로드하도록 --service가 필요합니다",
        },
    ),
    "cli.usage.realRootService": (
        "real-root changes require --service or --managed-systemd so the service reloads the committed config",
        "Go CLI argument validation: a real-root change was requested without a way to make the service reload.",
        {
            "en": "real-root changes require --service or --managed-systemd so the service reloads the committed config",
            "zh": "真实根目录变更需要 --service 或 --managed-systemd，以便服务重新加载已提交的配置",
            "fr": "les modifications de racine réelle exigent --service ou --managed-systemd pour que le service recharge la configuration validée",
            "fa": "تغییرات روت واقعی به --service یا --managed-systemd نیاز دارد تا سرویس پیکربندی ثبت‌شده را دوباره بارگذاری کند",
            "ru": "изменения реального корня требуют --service или --managed-systemd, чтобы служба перезагрузила зафиксированную конфигурацию",
            "ko": "실제 루트 변경에는 서비스가 커밋된 구성을 다시 읽도록 --service 또는 --managed-systemd가 필요합니다",
        },
    ),
    "cli.usage.realRootServiceHot": (
        "real-root changes require --service, --managed-systemd, or --experimental-hot for a running API",
        "Go CLI argument validation: a real-root change touched a running API without a reload path.",
        {
            "en": "real-root changes require --service, --managed-systemd, or --experimental-hot for a running API",
            "zh": "真实根目录变更涉及运行中的 API 时，需要 --service、--managed-systemd 或 --experimental-hot",
            "fr": "les modifications de racine réelle exigent --service, --managed-systemd ou --experimental-hot pour une API en cours d’exécution",
            "fa": "تغییرات روت واقعی برای API در حال اجرا به --service، --managed-systemd یا --experimental-hot نیاز دارد",
            "ru": "изменения реального корня для работающего API требуют --service, --managed-systemd или --experimental-hot",
            "ko": "실행 중인 API에 대한 실제 루트 변경에는 --service, --managed-systemd 또는 --experimental-hot이 필요합니다",
        },
    ),
    "cli.usage.managedSystemdOnly": (
        "--managed-systemd is only available for real-root Xray user changes and cannot be combined with --service or --experimental-hot",
        "Go CLI argument validation: --managed-systemd was used outside the one flow that supports it.",
        {
            "en": "--managed-systemd is only available for real-root Xray user changes and cannot be combined with --service or --experimental-hot",
            "zh": "--managed-systemd 仅适用于真实根目录的 Xray 用户变更，且不能与 --service 或 --experimental-hot 同时使用",
            "fr": "--managed-systemd n’est disponible que pour les modifications d’utilisateur Xray en racine réelle et ne peut pas être combiné avec --service ou --experimental-hot",
            "fa": "--managed-systemd فقط برای تغییرات کاربر Xray در روت واقعی است و با --service یا --experimental-hot ترکیب نمی‌شود",
            "ru": "--managed-systemd доступен только для изменений пользователей Xray в реальном корне и не сочетается с --service или --experimental-hot",
            "ko": "--managed-systemd는 실제 루트의 Xray 사용자 변경에만 사용할 수 있으며 --service 또는 --experimental-hot과 함께 쓸 수 없습니다",
        },
    ),
}


def main() -> int:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from translate_go import source_digest

    catalog = json.load(open(CATALOG, encoding="utf-8"))
    messages = catalog["messages"]
    added = 0
    for key, (source, context, translations) in ENTRIES.items():
        if key in messages:
            continue
        missing = [lang for lang in LANGS if not translations.get(lang, "").strip()]
        if missing:
            print("missing translations for %s: %s" % (key, ",".join(missing)), file=sys.stderr)
            return 1
        messages[key] = {
            "source": source,
            "context": context,
            "translations": {lang: translations[lang] for lang in LANGS},
            "reviewStatus": "unreviewed",
            "sourceHash": source_digest(source, context),
        }
        added += 1
    if added:
        with open(CATALOG, "w", encoding="utf-8") as fh:
            json.dump(catalog, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
    manifest = json.load(open(MANIFEST, encoding="utf-8"))
    manifest["keys"] = sorted(messages)
    with open(MANIFEST, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    print("added %d keys, catalog now %d keys, manifest %d" % (added, len(messages), len(manifest["keys"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
