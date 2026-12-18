#!/usr/bin/env python3
"""Add the round-3 menu messages to the embedded Go catalog.

Round 3 replaces the free-form public-port preview text with structured fields,
splits the port result into "verified / committed-but-unverified", and gives the
cancel page a task-scoped frame. Those screens need their own keys.

Every entry is written with reviewStatus=unreviewed on purpose: the translations
below were authored by the implementer, not signed off by a native reviewer, and
the catalog must not claim otherwise. Run with --check afterwards to prove the
format verbs and protected tokens survive in all six languages.
"""
import argparse
import hashlib
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
CATALOG = os.path.join(ROOT, "internal/i18n/catalog.json")
MANIFEST = os.path.join(ROOT, "i18n/go/catalog_keys.json")

LANGS = ("en", "zh", "fr", "fa", "ru", "ko")

# key: (source, context, {lang: text})
ENTRIES = {
    "menu.publicPort.node": (
        "Node: %s",
        "Go CLI menu: public port preview field naming the node transport",
        {
            "en": "Node: %s",
            "zh": "节点：%s",
            "fr": "Nœud : %s",
            "fa": "گره: %s",
            "ru": "Узел: %s",
            "ko": "노드: %s",
        },
    ),
    "menu.publicPort.current": (
        "Current port: %s",
        "Go CLI menu: public port preview field with the port in effect now",
        {
            "en": "Current port: %s",
            "zh": "当前端口：%s",
            "fr": "Port actuel : %s",
            "fa": "درگاه فعلی: %s",
            "ru": "Текущий порт: %s",
            "ko": "현재 포트: %s",
        },
    ),
    "menu.publicPort.new": (
        "New port: %s",
        "Go CLI menu: public port preview field with the requested port",
        {
            "en": "New port: %s",
            "zh": "新端口：%s",
            "fr": "Nouveau port : %s",
            "fa": "درگاه جدید: %s",
            "ru": "Новый порт: %s",
            "ko": "새 포트: %s",
        },
    ),
    "menu.publicPort.clientWarn": (
        "Clients must update the connection port.",
        "Go CLI menu: public port preview warning that client settings change",
        {
            "en": "Clients must update the connection port.",
            "zh": "客户端需要更新连接端口。",
            "fr": "Les clients doivent mettre à jour le port de connexion.",
            "fa": "کلاینت‌ها باید درگاه اتصال را به‌روزرسانی کنند.",
            "ru": "Клиентам нужно обновить порт подключения.",
            "ko": "클라이언트의 연결 포트를 갱신해야 합니다.",
        },
    ),
    "menu.publicPort.precheck": (
        "Checks for port conflicts and applicable config before the change.",
        "Go CLI menu: public port preview pre-check note",
        {
            "en": "Checks for port conflicts and applicable config before the change.",
            "zh": "变更前检查端口冲突和适用配置。",
            "fr": "Vérifie les conflits de port et la configuration applicable avant le changement.",
            "fa": "پیش از تغییر، تداخل درگاه و پیکربندی مربوط بررسی می‌شود.",
            "ru": "Перед изменением проверяются конфликты портов и применимая конфигурация.",
            "ko": "변경 전에 포트 충돌과 적용 가능한 구성을 확인합니다.",
        },
    ),
    "menu.publicPort.transactionNote": (
        "Validation and failure recovery run through the existing transaction.",
        "Go CLI menu: public port preview note that the change is transactional",
        {
            "en": "Validation and failure recovery run through the existing transaction.",
            "zh": "按现有事务执行验证及失败恢复。",
            "fr": "La validation et la reprise sur échec passent par la transaction existante.",
            "fa": "اعتبارسنجی و بازیابی خطا از طریق تراکنش موجود انجام می‌شود.",
            "ru": "Проверка и откат выполняются в рамках существующей транзакции.",
            "ko": "검증과 실패 복구는 기존 트랜잭션으로 수행됩니다.",
        },
    ),
    "menu.publicPort.linksHint": (
        "Connection links are hidden; press S to show them in this terminal.",
        "Go CLI menu: public port preview hint that credential links need an explicit key",
        {
            "en": "Connection links are hidden; press S to show them in this terminal.",
            "zh": "连接信息已隐藏，按 S 在本终端显示。",
            "fr": "Les liens de connexion sont masqués ; appuyez sur S pour les afficher dans ce terminal.",
            "fa": "پیوندهای اتصال پنهان است؛ برای نمایش در همین ترمینال S را بزنید.",
            "ru": "Ссылки подключения скрыты; нажмите S, чтобы показать их в этом терминале.",
            "ko": "연결 링크는 숨겨져 있습니다. 이 터미널에서 보려면 S를 누르세요.",
        },
    ),
    "menu.publicPort.showLinks": (
        "Show old/new connection links",
        "Go CLI menu: public port preview action that reveals credential links",
        {
            "en": "Show old/new connection links",
            "zh": "查看旧/新连接信息",
            "fr": "Afficher les liens de connexion avant/après",
            "fa": "نمایش پیوندهای اتصال قدیم/جدید",
            "ru": "Показать старые и новые ссылки подключения",
            "ko": "이전/새 연결 링크 보기",
        },
    ),
    "menu.publicPort.linksHeading": (
        "Connection links (sensitive)",
        "Go CLI menu: public port preview heading for the on-demand link block",
        {
            "en": "Connection links (sensitive)",
            "zh": "连接信息（敏感）",
            "fr": "Liens de connexion (sensibles)",
            "fa": "پیوندهای اتصال (حساس)",
            "ru": "Ссылки подключения (конфиденциально)",
            "ko": "연결 링크(민감)",
        },
    ),
    "menu.publicPort.linkOld": (
        "Before: %s",
        "Go CLI menu: public port preview label for the link with the current port",
        {
            "en": "Before: %s",
            "zh": "变更前：%s",
            "fr": "Avant : %s",
            "fa": "پیش از تغییر: %s",
            "ru": "До: %s",
            "ko": "변경 전: %s",
        },
    ),
    "menu.publicPort.linkNew": (
        "After: %s",
        "Go CLI menu: public port preview label for the link with the new port",
        {
            "en": "After: %s",
            "zh": "变更后：%s",
            "fr": "Après : %s",
            "fa": "پس از تغییر: %s",
            "ru": "После: %s",
            "ko": "변경 후: %s",
        },
    ),
    "menu.publicPort.linkOwner": (
        "User: %s",
        "Go CLI menu: public port preview label naming which user a link belongs to",
        {
            "en": "User: %s",
            "zh": "用户：%s",
            "fr": "Utilisateur : %s",
            "fa": "کاربر: %s",
            "ru": "Пользователь: %s",
            "ko": "사용자: %s",
        },
    ),
    "menu.publicPort.linksFailed": (
        "Connection links unavailable: %s",
        "Go CLI menu: public port preview when the link cannot be rendered",
        {
            "en": "Connection links unavailable: %s",
            "zh": "连接信息不可用：%s",
            "fr": "Liens de connexion indisponibles : %s",
            "fa": "پیوندهای اتصال در دسترس نیست: %s",
            "ru": "Ссылки подключения недоступны: %s",
            "ko": "연결 링크를 사용할 수 없습니다: %s",
        },
    ),
    "menu.publicPort.confirmAction": (
        "Confirm change",
        "Go CLI menu: public port preview primary action",
        {
            "en": "Confirm change",
            "zh": "确认变更",
            "fr": "Confirmer le changement",
            "fa": "تأیید تغییر",
            "ru": "Подтвердить изменение",
            "ko": "변경 확인",
        },
    ),
    "menu.cancel.default": (
        "Cancel (default)",
        "Go CLI menu: cancel action marked as the default choice",
        {
            "en": "Cancel (default)",
            "zh": "取消（默认）",
            "fr": "Annuler (par défaut)",
            "fa": "لغو (پیش‌فرض)",
            "ru": "Отмена (по умолчанию)",
            "ko": "취소(기본값)",
        },
    ),
    "menu.publicPort.confirmPrompt": (
        "Confirm",
        "Go CLI menu: input prompt on the public port confirmation page",
        {
            "en": "Confirm",
            "zh": "确认",
            "fr": "Confirmer",
            "fa": "تأیید",
            "ru": "Подтверждение",
            "ko": "확인",
        },
    ),
    "menu.port.result.okTitle": (
        "Public port changed successfully",
        "Go CLI menu: port result page title when every check really passed",
        {
            "en": "Public port changed successfully",
            "zh": "端口修改成功",
            "fr": "Port public modifié avec succès",
            "fa": "درگاه عمومی با موفقیت تغییر کرد",
            "ru": "Публичный порт успешно изменён",
            "ko": "공개 포트가 변경되었습니다",
        },
    ),
    "menu.port.result.arrow": (
        "%s → %s",
        "Go CLI menu: port result change line, old arrow new",
        {
            "en": "%s → %s",
            "zh": "%s → %s",
            "fr": "%s → %s",
            "fa": "%s → %s",
            "ru": "%s → %s",
            "ko": "%s → %s",
        },
    ),
    "menu.port.result.validated": (
        "Configuration validated",
        "Go CLI menu: port result check row for config validation",
        {
            "en": "Configuration validated",
            "zh": "配置校验通过",
            "fr": "Configuration validée",
            "fa": "پیکربندی اعتبارسنجی شد",
            "ru": "Конфигурация проверена",
            "ko": "구성 검증 통과",
        },
    ),
    "menu.port.result.clientOK": (
        "Client request on the new port succeeded",
        "Go CLI menu: port result check row, only shown after a real client request passed",
        {
            "en": "Client request on the new port succeeded",
            "zh": "新端口客户端请求通过",
            "fr": "La requête client sur le nouveau port a réussi",
            "fa": "درخواست کلاینت روی درگاه جدید موفق بود",
            "ru": "Клиентский запрос на новом порту выполнен",
            "ko": "새 포트의 클라이언트 요청 성공",
        },
    ),
    "menu.port.result.partialTitle": (
        "Configuration committed; business check incomplete",
        "Go CLI menu: port result title when the config committed but the client check did not pass",
        {
            "en": "Configuration committed; business check incomplete",
            "zh": "配置已提交，业务验证未完成",
            "fr": "Configuration validée ; vérification métier incomplète",
            "fa": "پیکربندی ثبت شد؛ بررسی کارکرد کامل نشد",
            "ru": "Конфигурация применена; проверка работы не завершена",
            "ko": "구성이 반영되었으나 업무 검증이 완료되지 않았습니다",
        },
    ),
    "menu.port.result.partialNext": (
        "Check the running service and data plane first.",
        "Go CLI menu: port result next step when the business check is incomplete",
        {
            "en": "Check the running service and data plane first.",
            "zh": "请先检查当前服务与数据面。",
            "fr": "Vérifiez d'abord le service en cours et le plan de données.",
            "fa": "نخست سرویس در حال اجرا و مسیر داده را بررسی کنید.",
            "ru": "Сначала проверьте работающую службу и плоскость данных.",
            "ko": "먼저 실행 중인 서비스와 데이터 경로를 확인하세요.",
        },
    ),
    "menu.port.result.showLinks": (
        "View the new connection information",
        "Go CLI menu: port result action that opens the new connection links",
        {
            "en": "View the new connection information",
            "zh": "查看新的连接信息",
            "fr": "Voir les nouvelles informations de connexion",
            "fa": "نمایش اطلاعات اتصال جدید",
            "ru": "Посмотреть новые данные подключения",
            "ko": "새 연결 정보 보기",
        },
    ),
    "menu.port.result.errorTitle": (
        "Change did not complete",
        "Go CLI menu: port result title for a failed change",
        {
            "en": "Change did not complete",
            "zh": "修改未完成",
            "fr": "Le changement n'a pas abouti",
            "fa": "تغییر کامل نشد",
            "ru": "Изменение не выполнено",
            "ko": "변경이 완료되지 않았습니다",
        },
    ),
    "menu.port.result.reason": (
        "Reason: %s",
        "Go CLI menu: port result row naming the failure reason",
        {
            "en": "Reason: %s",
            "zh": "原因：%s",
            "fr": "Raison : %s",
            "fa": "دلیل: %s",
            "ru": "Причина: %s",
            "ko": "원인: %s",
        },
    ),
    "menu.port.result.rollbackVerified": (
        "Previous configuration and service verified as restored",
        "Go CLI menu: port result row, only shown after the old link was re-probed",
        {
            "en": "Previous configuration and service verified as restored",
            "zh": "已验证原配置和服务已恢复",
            "fr": "Configuration et service précédents vérifiés comme restaurés",
            "fa": "پیکربندی و سرویس پیشین بازگردانده و تأیید شد",
            "ru": "Прежняя конфигурация и служба проверены как восстановленные",
            "ko": "이전 구성과 서비스 복구가 검증되었습니다",
        },
    ),
    "menu.port.result.rollbackUnknown": (
        "Rollback requested but not verified",
        "Go CLI menu: port result row when the rollback could not be proven",
        {
            "en": "Rollback requested but not verified",
            "zh": "已请求回滚，但未验证",
            "fr": "Retour arrière demandé mais non vérifié",
            "fa": "بازگردانی درخواست شد اما تأیید نشد",
            "ru": "Откат запрошен, но не проверен",
            "ko": "롤백을 요청했으나 검증되지 않았습니다",
        },
    ),
    "menu.port.result.diagnostics": (
        "View diagnostic details",
        "Go CLI menu: port result action that opens the bounded failure detail",
        {
            "en": "View diagnostic details",
            "zh": "查看详细诊断",
            "fr": "Voir les détails de diagnostic",
            "fa": "نمایش جزئیات تشخیصی",
            "ru": "Посмотреть диагностику",
            "ko": "진단 상세 보기",
        },
    ),
    "menu.port.result.runDiagnostics": (
        "Run diagnostics",
        "Go CLI menu: port result action that dispatches the doctor command",
        {
            "en": "Run diagnostics",
            "zh": "运行诊断",
            "fr": "Lancer le diagnostic",
            "fa": "اجرای تشخیص",
            "ru": "Запустить диагностику",
            "ko": "진단 실행",
        },
    ),
    "menu.certStatus.heading": (
        "Certificate status",
        "Go CLI menu: certificate status page title",
        {
            "en": "Certificate status",
            "zh": "证书状态",
            "fr": "État du certificat",
            "fa": "وضعیت گواهی",
            "ru": "Состояние сертификата",
            "ko": "인증서 상태",
        },
    ),
    "menu.state.line": (
        "Status: %s",
        "Go CLI menu: home status line; the separator must stay locale-correct",
        {
            "en": "Status: %s",
            "zh": "状态：%s",
            "fr": "État : %s",
            "fa": "وضعیت: %s",
            "ru": "Состояние: %s",
            "ko": "상태: %s",
        },
    ),
    "menu.result.return.nodes": (
        "Return to node management",
        "Go CLI menu: result page footer for node tasks",
        {
            "en": "Return to node management",
            "zh": "返回节点管理",
            "fr": "Retour à la gestion des nœuds",
            "fa": "بازگشت به مدیریت گره",
            "ru": "Вернуться к управлению узлами",
            "ko": "노드 관리로 돌아가기",
        },
    ),
    "menu.label.separator": (
        ": ",
        "Go CLI menu: separator between a localized label and its value",
        {
            "en": ": ",
            "zh": "：",
            "fr": " : ",
            "fa": ": ",
            "ru": ": ",
            "ko": ": ",
        },
    ),
    "menu.port.result.probeMissing": (
        "no probe verdict was reported",
        "Go CLI menu: reason shown when the core returned no client-probe verdict",
        {
            "en": "no probe verdict was reported",
            "zh": "未返回探测结论",
            "fr": "aucun verdict de sonde n'a été rapporté",
            "fa": "هیچ نتیجه‌ای از بررسی گزارش نشد",
            "ru": "результат проверки не получен",
            "ko": "검증 결과가 보고되지 않음",
        },
    ),
    "menu.port.result.probeSkipped": (
        "the client probe did not run",
        "Go CLI menu: reason shown when the core skipped the client probe",
        {
            "en": "the client probe did not run",
            "zh": "客户端探测未执行",
            "fr": "la sonde client n'a pas été exécutée",
            "fa": "بررسی کلاینت اجرا نشد",
            "ru": "проверка клиента не выполнялась",
            "ko": "클라이언트 검증이 실행되지 않음",
        },
    ),
    "menu.port.result.probeFailed": (
        "the client probe failed",
        "Go CLI menu: reason shown when the client probe ran and failed",
        {
            "en": "the client probe failed",
            "zh": "客户端探测失败",
            "fr": "la sonde client a échoué",
            "fa": "بررسی کلاینت ناموفق بود",
            "ru": "проверка клиента не удалась",
            "ko": "클라이언트 검증 실패",
        },
    ),
}


def source_digest(source, context):
    """Use the real pipeline's digest so --check never reports a stale entry."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from translate_go import source_digest as real_source_digest

    return real_source_digest(source, context)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--catalog", default=CATALOG)
    ap.add_argument("--manifest", default=MANIFEST)
    args = ap.parse_args()

    doc = json.load(open(args.catalog, encoding="utf-8"))
    messages = doc["messages"]
    added, skipped = [], []
    for key, (source, context, translations) in ENTRIES.items():
        if key in messages:
            skipped.append(key)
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
        added.append(key)

    # Keep the catalog's existing order and append only the new keys. The
    # shipped file is grouped by screen, not alphabetised; re-sorting it turns a
    # 37-key addition into a 12k-line diff and hides the real change.
    with open(args.catalog, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
        fh.write("\n")

    manifest = json.load(open(args.manifest, encoding="utf-8"))
    manifest["keys"] = sorted(set(manifest["keys"]) | set(messages))
    with open(args.manifest, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2)
        fh.write("\n")

    print("added %d, skipped %d, catalog now %d messages" % (len(added), len(skipped), len(messages)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
