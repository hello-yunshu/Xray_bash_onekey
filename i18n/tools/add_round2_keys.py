#!/usr/bin/env python3
"""Add the migration-ladder round-2 menu strings to the Go catalog.

Additive only: existing entries keep their order, formatting and reviewStatus.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import translate_go  # noqa: E402

CATALOG = Path(__file__).resolve().parents[1] / "catalog.json" if (Path(__file__).resolve().parents[1] / "catalog.json").exists() else Path(__file__).resolve().parents[2] / "internal" / "i18n" / "catalog.json"

CONTEXT = "Go terminal menu: legacy migration ladder"

ENTRIES = {
    "menu.home.dualEntry": {
        "source": "Migration staged: the manager and the Bash entry coexist (%s).",
        "zh": "迁移已暂存：管理器与 Bash 入口同时存在（%s）。",
        "fr": "Migration préparée : le gestionnaire et l’entrée Bash coexistent (%s).",
        "fa": "مهاجرت آماده شده است: مدیر و ورودی Bash هم‌زمان وجود دارند (%s).",
        "ru": "Миграция подготовлена: менеджер и Bash-вход существуют одновременно (%s).",
        "ko": "마이그레이션이 준비되었습니다: 관리자와 Bash 진입점이 함께 있습니다(%s).",
    },
    "menu.home.dualEntryHint": {
        "source": "Finish or roll back in Maintenance, Migration and repair so only one entry remains.",
        "zh": "请在“维护 → 迁移与修复”完成或回滚，只保留一个入口。",
        "fr": "Terminez ou annulez dans Maintenance, Migration et réparation pour ne garder qu’une entrée.",
        "fa": "برای باقی ماندن تنها یک ورودی، در نگهداری، مهاجرت و تعمیر کار را کامل یا بازگردانی کنید.",
        "ru": "Завершите или откатйте миграцию в разделе «Обслуживание → Миграция и восстановление», чтобы остался один вход.",
        "ko": "유지 관리 → 마이그레이션 및 복구에서 완료하거나 되돌려 진입점을 하나만 남기세요.",
    },
    "menu.migrate.prepare.recovery": {
        "source": "Recovery entry: %s",
        "zh": "恢复入口：%s",
        "fr": "Entrée de secours : %s",
        "fa": "ورودی بازیابی: %s",
        "ru": "Вход восстановления: %s",
        "ko": "복구 진입점: %s",
    },
    "menu.migrate.prepare.noRecovery": {
        "source": "The independent recovery entry is missing at %s, so activation would fail. Install idleleo-recover there or beside the manager, then retry.",
        "zh": "%s 缺少独立恢复入口，激活会失败。请在该路径或管理器同级安装 idleleo-recover 后重试。",
        "fr": "L’entrée de secours indépendante manque dans %s : l’activation échouerait. Installez idleleo-recover à cet emplacement ou à côté du gestionnaire, puis réessayez.",
        "fa": "ورودی بازیابی مستقل در %s وجود ندارد، بنابراین فعال‌سازی شکست می‌خورد. idleleo-recover را همان‌جا یا کنار مدیر نصب کنید و دوباره تلاش کنید.",
        "ru": "Независимый вход восстановления отсутствует в %s, поэтому активация завершится ошибкой. Установите idleleo-recover туда или рядом с менеджером и повторите.",
        "ko": "%s에 독립 복구 진입점이 없어 활성화가 실패합니다. 해당 경로나 관리자 옆에 idleleo-recover를 설치한 뒤 다시 시도하세요.",
    },
    "menu.edit.result.uncommitted": {
        "source": "Nothing was committed; the previous configuration remains in effect.",
        "zh": "没有提交任何更改；原配置仍然生效。",
        "fr": "Rien n’a été validé ; la configuration précédente reste en vigueur.",
        "fa": "هیچ تغییری ثبت نشد؛ پیکربندی قبلی همچنان معتبر است.",
        "ru": "Ничего не применено; прежняя конфигурация продолжает действовать.",
        "ko": "아무것도 커밋되지 않았으며 이전 구성이 그대로 적용됩니다.",
    },
    "menu.edit.result.failedNext": {
        "source": "Check the service status and logs, then retry; the previous configuration is still active.",
        "zh": "请检查服务状态和日志后重试；原配置仍然生效。",
        "fr": "Vérifiez l’état du service et les journaux, puis réessayez ; la configuration précédente reste active.",
        "fa": "وضعیت سرویس و گزارش‌ها را بررسی کنید و دوباره تلاش کنید؛ پیکربندی قبلی فعال است.",
        "ru": "Проверьте состояние службы и журналы, затем повторите; прежняя конфигурация активна.",
        "ko": "서비스 상태와 로그를 확인한 뒤 다시 시도하세요. 이전 구성은 계속 활성 상태입니다.",
    },
    "menu.migrate.rollback.exportFailed": {
        "source": "The pre-rollback metadata export failed (%s); the entry is unchanged.",
        "zh": "回滚前的元数据导出失败（%s）；入口未改变。",
        "fr": "L’export des métadonnées avant retour arrière a échoué (%s) ; l’entrée est inchangée.",
        "fa": "برون‌بری فراداده پیش از بازگردانی ناموفق بود (%s)؛ ورودی تغییری نکرد.",
        "ru": "Экспорт метаданных перед откатом не удался (%s); вход не изменён.",
        "ko": "되돌리기 전 메타데이터 내보내기가 실패했습니다(%s). 진입점은 변경되지 않았습니다.",
    },
    "menu.migrate.validate.noValidator": {
        "source": "The Xray validator is missing at %s, so the staged candidate cannot be checked. Install it, then retry.",
        "zh": "%s 缺少 Xray 校验程序，无法校验已暂存的候选二进制。请安装后重试。",
        "fr": "Le validateur Xray manque dans %s : le candidat préparé ne peut pas être vérifié. Installez-le, puis réessayez.",
        "fa": "اعتبارسنج Xray در %s وجود ندارد، بنابراین نامزد آماده‌شده بررسی نمی‌شود. آن را نصب کنید و دوباره تلاش کنید.",
        "ru": "Валидатор Xray отсутствует в %s, поэтому подготовленный кандидат нельзя проверить. Установите его и повторите.",
        "ko": "%s에 Xray 검증기가 없어 준비된 후보를 확인할 수 없습니다. 설치한 뒤 다시 시도하세요.",
    },
}


def main() -> int:
    raw = CATALOG.read_text(encoding="utf-8")
    doc = json.loads(raw)
    messages = doc["messages"]
    added = 0
    for key, spec in ENTRIES.items():
        if key in messages:
            print(f"skip existing {key}")
            continue
        source = spec["source"]
        translations = {"en": source}
        for lang in ("zh", "fr", "fa", "ru", "ko"):
            translations[lang] = spec[lang]
        messages[key] = {
            "source": source,
            "context": CONTEXT,
            "translations": translations,
            "sourceHash": translate_go.source_digest(source, CONTEXT),
            "reviewStatus": "owner-accepted",
        }
        added += 1
    if added == 0:
        print("nothing to add")
        return 0
    out = json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
    CATALOG.write_text(out, encoding="utf-8")
    print(f"added {added} keys, total {len(messages)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
