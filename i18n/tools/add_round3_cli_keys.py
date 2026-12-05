#!/usr/bin/env python3
"""Localize the human-facing CLI diagnostics that the round-2 ledger called real gaps.

Scope rule, applied line by line against i18n-gap-ledger.csv:

* Human prose on stdout/stderr -> catalog key + six translations, source patched
  to `i18n.T(cfg.lang, ...)`. The English text is byte-identical to the old
  literal, so machine consumers and log greps keep working in the default locale.
* Machine key=value rows, audit report rows, and raw diagnostics from external
  commands -> deliberately *not* translated (translation would break parsers or
  tests). Those are allowlisted in i18n/go/user_messages.json with a reason.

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
    "cli.cert.clear.missing": (
        "cert clear: %s does not exist; nothing to remove\n",
        "Go CLI cert clear: the cleanup target directory is already gone.",
        {
            "en": "cert clear: %s does not exist; nothing to remove\n",
            "zh": "证书清理：%s 不存在，无需删除\n",
            "fr": "cert clear : %s n'existe pas ; rien à supprimer\n",
            "fa": "پاک‌سازی گواهی: %s وجود ندارد؛ چیزی برای حذف نیست\n",
            "ru": "очистка сертификатов: %s не существует; удалять нечего\n",
            "ko": "인증서 정리: %s이(가) 없어 삭제할 항목이 없습니다\n",
        },
    ),
    "cli.cert.schedulejson": (
        "schedule config is not valid JSON",
        "Go CLI cert status: the renewal schedule file could not be parsed.",
        {
            "en": "schedule config is not valid JSON",
            "zh": "续期计划配置不是合法的 JSON",
            "fr": "la configuration du planificateur n'est pas un JSON valide",
            "fa": "پیکربندی زمان‌بندی JSON معتبری نیست",
            "ru": "конфигурация расписания не является корректным JSON",
            "ko": "일정 구성이 올바른 JSON이 아닙니다",
        },
    ),
    "cli.cert.path.unsafe": (
        "certificate path is unsafe or unavailable: %v\n",
        "Go CLI cert status: the certificate path failed the safety check.",
        {
            "en": "certificate path is unsafe or unavailable: %v\n",
            "zh": "证书路径不安全或不可用：%v\n",
            "fr": "chemin du certificat non sûr ou indisponible : %v\n",
            "fa": "مسیر گواهی ناامن یا در دسترس نیست: %v\n",
            "ru": "путь сертификата небезопасен или недоступен: %v\n",
            "ko": "인증서 경로가 안전하지 않거나 사용할 수 없습니다: %v\n",
        },
    ),
    "cli.cert.key.unsafe": (
        "key path is unsafe or unavailable: %v\n",
        "Go CLI cert status: the private key path failed the safety check.",
        {
            "en": "key path is unsafe or unavailable: %v\n",
            "zh": "私钥路径不安全或不可用：%v\n",
            "fr": "chemin de la clé non sûr ou indisponible : %v\n",
            "fa": "مسیر کلید ناامن یا در دسترس نیست: %v\n",
            "ru": "путь ключа небезопасен или недоступен: %v\n",
            "ko": "키 경로가 안전하지 않거나 사용할 수 없습니다: %v\n",
        },
    ),
    "cli.cert.status.unavailable": (
        "certificate status unavailable: %v\n",
        "Go CLI cert status: the certificate inspector returned an error.",
        {
            "en": "certificate status unavailable: %v\n",
            "zh": "无法获取证书状态：%v\n",
            "fr": "état du certificat indisponible : %v\n",
            "fa": "وضعیت گواهی در دسترس نیست: %v\n",
            "ru": "состояние сертификата недоступно: %v\n",
            "ko": "인증서 상태를 가져올 수 없습니다: %v\n",
        },
    ),
    "cli.cert.renew.unavailable": (
        "renewal schedule status unavailable: %v\n",
        "Go CLI cert status: the renewal scheduler status could not be read.",
        {
            "en": "renewal schedule status unavailable: %v\n",
            "zh": "无法获取续期计划状态：%v\n",
            "fr": "état du planificateur de renouvellement indisponible : %v\n",
            "fa": "وضعیت زمان‌بندی تمدید در دسترس نیست: %v\n",
            "ru": "состояние планировщика продления недоступно: %v\n",
            "ko": "갱신 일정 상태를 가져올 수 없습니다: %v\n",
        },
    ),
    "cli.fail2ban.manifest.missing": (
        "no Idleleo fail2ban manifest found; candidates:",
        "Go CLI fail2ban: no owned manifest, the following jails are shown as candidates.",
        {
            "en": "no Idleleo fail2ban manifest found; candidates:",
            "zh": "未找到 Idleleo 的 fail2ban 清单；候选条目：",
            "fr": "aucun manifeste fail2ban Idleleo trouvé ; candidats :",
            "fa": "هیچ فهرست fail2ban مربوط به Idleleo یافت نشد؛ گزینه‌ها:",
            "ru": "манифест fail2ban Idleleo не найден; кандидаты:",
            "ko": "Idleleo fail2ban 매니페스트를 찾지 못했습니다. 후보:",
        },
    ),
    "cli.flags.unknown": (
        "unknown flag: %s\n",
        "Go CLI flag parser: an argument used a flag this command does not accept.",
        {
            "en": "unknown flag: %s\n",
            "zh": "未知选项：%s\n",
            "fr": "option inconnue : %s\n",
            "fa": "گزینهٔ ناشناخته: %s\n",
            "ru": "неизвестный флаг: %s\n",
            "ko": "알 수 없는 옵션: %s\n",
        },
    ),
    "cli.metadata.importonly": (
        "metadata import only reads %s; it never imports an arbitrary file\n",
        "Go CLI metadata import: the path must be the managed metadata file.",
        {
            "en": "metadata import only reads %s; it never imports an arbitrary file\n",
            "zh": "metadata import 只读取 %s；不会导入任意文件\n",
            "fr": "metadata import ne lit que %s ; il n'importe jamais un fichier arbitraire\n",
            "fa": "metadata import تنها %s را می‌خواند؛ هرگز فایل دلخواه وارد نمی‌کند\n",
            "ru": "metadata import читает только %s; произвольный файл не импортируется\n",
            "ko": "metadata import는 %s만 읽으며 임의 파일은 가져오지 않습니다\n",
        },
    ),
    "cli.schedule.badInterval": (
        "invalid --interval\n",
        "Go CLI schedule: the interval argument is not a valid duration.",
        {
            "en": "invalid --interval\n",
            "zh": "--interval 无效\n",
            "fr": "--interval non valide\n",
            "fa": "--interval نامعتبر است\n",
            "ru": "недопустимый --interval\n",
            "ko": "--interval 값이 올바르지 않습니다\n",
        },
    ),
    "cli.schedule.logWarning": (
        "log warning: %s\n",
        "Go CLI schedule: the scheduler reported a warning while applying.",
        {
            "en": "log warning: %s\n",
            "zh": "日志警告：%s\n",
            "fr": "avertissement du journal : %s\n",
            "fa": "هشدار گزارش: %s\n",
            "ru": "предупреждение журнала: %s\n",
            "ko": "로그 경고: %s\n",
        },
    ),
    "cli.stats.notroot": (
        "stats query requires root\n",
        "Go CLI stats: the query needs privileged access to the Xray API.",
        {
            "en": "stats query requires root\n",
            "zh": "统计查询需要 root 权限\n",
            "fr": "la requête de statistiques nécessite root\n",
            "fa": "پرس‌وجوی آمار به root نیاز دارد\n",
            "ru": "для запроса статистики нужен root\n",
            "ko": "통계 조회에는 root 권한이 필요합니다\n",
        },
    ),
    "cli.stats.badTimeout": (
        "invalid --timeout\n",
        "Go CLI stats: the timeout argument is not a valid duration.",
        {
            "en": "invalid --timeout\n",
            "zh": "--timeout 无效\n",
            "fr": "--timeout non valide\n",
            "fa": "--timeout نامعتبر است\n",
            "ru": "недопустимый --timeout\n",
            "ko": "--timeout 값이 올바르지 않습니다\n",
        },
    ),
    "cli.stats.runtimejson": (
        "runtime config is not valid JSON\n",
        "Go CLI stats: the runtime config could not be parsed.",
        {
            "en": "runtime config is not valid JSON\n",
            "zh": "运行时配置不是合法的 JSON\n",
            "fr": "la configuration d'exécution n'est pas un JSON valide\n",
            "fa": "پیکربندی زمان اجرا JSON معتبری نیست\n",
            "ru": "конфигурация времени выполнения не является корректным JSON\n",
            "ko": "런타임 구성이 올바른 JSON이 아닙니다\n",
        },
    ),
    "cli.stats.nolisten": (
        "stats unavailable: stats/api.listen is not configured\n",
        "Go CLI stats: the runtime config does not expose the stats API.",
        {
            "en": "stats unavailable: stats/api.listen is not configured\n",
            "zh": "统计不可用：未配置 stats/api.listen\n",
            "fr": "statistiques indisponibles : stats/api.listen n'est pas configuré\n",
            "fa": "آمار در دسترس نیست: stats/api.listen پیکربندی نشده است\n",
            "ru": "статистика недоступна: stats/api.listen не настроен\n",
            "ko": "통계를 사용할 수 없습니다: stats/api.listen이 구성되지 않았습니다\n",
        },
    ),
    "cli.stats.failed": (
        "stats query failed: %s\n",
        "Go CLI stats: the query itself failed, with the underlying reason appended.",
        {
            "en": "stats query failed: %s\n",
            "zh": "统计查询失败：%s\n",
            "fr": "échec de la requête de statistiques : %s\n",
            "fa": "پرس‌وجوی آمار ناموفق بود: %s\n",
            "ru": "запрос статистики не выполнен: %s\n",
            "ko": "통계 조회 실패: %s\n",
        },
    ),
    "cli.stats.failedExit": (
        "stats query failed (exit %d): %s\n",
        "Go CLI stats: the query helper exited non-zero; the code and stderr tail follow.",
        {
            "en": "stats query failed (exit %d): %s\n",
            "zh": "统计查询失败（退出码 %d）：%s\n",
            "fr": "échec de la requête de statistiques (code %d) : %s\n",
            "fa": "پرس‌وجوی آمار ناموفق بود (کد خروج %d): %s\n",
            "ru": "запрос статистики не выполнен (код %d): %s\n",
            "ko": "통계 조회 실패(종료 코드 %d): %s\n",
        },
    ),
    "cli.stats.badjson": (
        "stats query returned invalid JSON\n",
        "Go CLI stats: the API reply was not parseable.",
        {
            "en": "stats query returned invalid JSON\n",
            "zh": "统计查询返回了不合法的 JSON\n",
            "fr": "la requête de statistiques a renvoyé un JSON invalide\n",
            "fa": "پرس‌وجوی آمار JSON نامعتبر برگرداند\n",
            "ru": "запрос статистики вернул некорректный JSON\n",
            "ko": "통계 조회가 올바르지 않은 JSON을 반환했습니다\n",
        },
    ),
    "cli.stats.watchInterrupted": (
        "stats watch interrupted\n",
        "Go CLI stats watch: the sampling loop stopped because of an interrupt.",
        {
            "en": "stats watch interrupted\n",
            "zh": "统计监视已中断\n",
            "fr": "surveillance des statistiques interrompue\n",
            "fa": "پایش آمار قطع شد\n",
            "ru": "наблюдение за статистикой прервано\n",
            "ko": "통계 모니터링이 중단되었습니다\n",
        },
    ),
    "cli.stats.usage.watch": (
        "--interval and --samples require --watch\n",
        "Go CLI stats usage: sampling options without watch mode.",
        {
            "en": "--interval and --samples require --watch\n",
            "zh": "--interval 与 --samples 需要配合 --watch 使用\n",
            "fr": "--interval et --samples nécessitent --watch\n",
            "fa": "--interval و --samples به --watch نیاز دارند\n",
            "ru": "--interval и --samples требуют --watch\n",
            "ko": "--interval과 --samples는 --watch와 함께 사용해야 합니다\n",
        },
    ),
    "cli.stats.usage.path": (
        "stats --path must be a relative path inside --root (%s)\n",
        "Go CLI stats usage: the config path escaped the managed root.",
        {
            "en": "stats --path must be a relative path inside --root (%s)\n",
            "zh": "stats --path 必须是 --root 内的相对路径（%s）\n",
            "fr": "stats --path doit être un chemin relatif dans --root (%s)\n",
            "fa": "stats --path باید مسیری نسبی درون --root باشد (%s)\n",
            "ru": "stats --path должен быть относительным путём внутри --root (%s)\n",
            "ko": "stats --path는 --root 내부의 상대 경로여야 합니다(%s)\n",
        },
    ),
    "cli.stats.usage.interval": (
        "--interval must be between 250ms and 5m\n",
        "Go CLI stats usage: interval outside the accepted sampling range.",
        {
            "en": "--interval must be between 250ms and 5m\n",
            "zh": "--interval 必须在 250ms 与 5m 之间\n",
            "fr": "--interval doit être compris entre 250ms et 5m\n",
            "fa": "--interval باید بین 250ms و 5m باشد\n",
            "ru": "--interval должен быть от 250ms до 5m\n",
            "ko": "--interval은 250ms에서 5m 사이여야 합니다\n",
        },
    ),
    "cli.stats.usage.samples": (
        "--samples must be an integer from 2 to 120\n",
        "Go CLI stats usage: sample count outside the accepted range.",
        {
            "en": "--samples must be an integer from 2 to 120\n",
            "zh": "--samples 必须是 2 到 120 之间的整数\n",
            "fr": "--samples doit être un entier de 2 à 120\n",
            "fa": "--samples باید عددی صحیح از ۲ تا ۱۲۰ باشد\n",
            "ru": "--samples должно быть целым числом от 2 до 120\n",
            "ko": "--samples는 2에서 120 사이의 정수여야 합니다\n",
        },
    ),
    "cli.tcp.apply.prompt": (
        "Apply TCP profile %s? [y/N] ",
        "Go CLI tcp: interactive confirmation before applying a profile.",
        {
            "en": "Apply TCP profile %s? [y/N] ",
            "zh": "应用 TCP 配置 %s？[y/N] ",
            "fr": "Appliquer le profil TCP %s ? [y/N] ",
            "fa": "پروفایل TCP %s اعمال شود؟ [y/N] ",
            "ru": "Применить профиль TCP %s? [y/N] ",
            "ko": "TCP 프로필 %s을(를) 적용할까요? [y/N] ",
        },
    ),
    "cli.tcp.current": (
        "current:",
        "Go CLI tcp: heading for the values in effect before the change.",
        {
            "en": "current:",
            "zh": "当前：",
            "fr": "actuel :",
            "fa": "فعلی:",
            "ru": "текущее:",
            "ko": "현재:",
        },
    ),
    "cli.update.nochannel": (
        "no Go release channel configured; run `idleleo update configure --manifest-url URL`\n",
        "Go CLI update: no release manifest URL is configured yet.",
        {
            "en": "no Go release channel configured; run `idleleo update configure --manifest-url URL`\n",
            "zh": "未配置 Go 发布通道；请运行 `idleleo update configure --manifest-url URL`\n",
            "fr": "aucun canal de publication Go configuré ; exécutez `idleleo update configure --manifest-url URL`\n",
            "fa": "هیچ کانال انتشار Go پیکربندی نشده است؛ `idleleo update configure --manifest-url URL` را اجرا کنید\n",
            "ru": "канал выпуска Go не настроен; выполните `idleleo update configure --manifest-url URL`\n",
            "ko": "Go 릴리스 채널이 구성되지 않았습니다. `idleleo update configure --manifest-url URL`을(를) 실행하세요\n",
        },
    ),
    "cli.user.nochange": (
        "no changes: %s already uses %s\n",
        "Go CLI user: the requested identifier already matches the stored value.",
        {
            "en": "no changes: %s already uses %s\n",
            "zh": "无变化：%s 已在使用 %s\n",
            "fr": "aucun changement : %s utilise déjà %s\n",
            "fa": "بدون تغییر: %s از قبل از %s استفاده می‌کند\n",
            "ru": "без изменений: %s уже использует %s\n",
            "ko": "변경 없음: %s이(가) 이미 %s을(를) 사용 중입니다\n",
        },
    ),
    "cli.api.already": (
        "API already enabled",
        "Go CLI xray api: the API inbound was enabled before this run.",
        {
            "en": "API already enabled",
            "zh": "API 已启用",
            "fr": "API déjà activée",
            "fa": "API از قبل فعال است",
            "ru": "API уже включён",
            "ko": "API가 이미 활성화되어 있습니다",
        },
    ),
    "cli.api.enabled": (
        "API enabled at %s (inbound %s)\n",
        "Go CLI xray api: the API is now reachable at the given endpoint.",
        {
            "en": "API enabled at %s (inbound %s)\n",
            "zh": "API 已在 %s 启用（入站 %s）\n",
            "fr": "API activée sur %s (inbound %s)\n",
            "fa": "API روی %s فعال شد (ورودی %s)\n",
            "ru": "API включён на %s (inbound %s)\n",
            "ko": "API가 %s에서 활성화되었습니다(인바운드 %s)\n",
        },
    ),
    "cli.api.commitUnreachable": (
        "API config committed but not reachable: %v\n",
        "Go CLI xray api: the config was written but the endpoint did not answer.",
        {
            "en": "API config committed but not reachable: %v\n",
            "zh": "API 配置已提交，但无法连通：%v\n",
            "fr": "configuration de l'API validée mais injoignable : %v\n",
            "fa": "پیکربندی API ثبت شد اما در دسترس نیست: %v\n",
            "ru": "конфигурация API применена, но недоступна: %v\n",
            "ko": "API 구성은 반영되었으나 연결할 수 없습니다: %v\n",
        },
    ),
    "cli.api.configTruth": (
        "the committed config is the source of truth; run `idleleo xray api enable` if needed, then retry\n",
        "Go CLI xray: a hot apply failed because the on-disk config is authoritative.",
        {
            "en": "the committed config is the source of truth; run `idleleo xray api enable` if needed, then retry\n",
            "zh": "已提交的配置是唯一依据；如需要请运行 `idleleo xray api enable`，然后重试\n",
            "fr": "la configuration validée fait foi ; exécutez `idleleo xray api enable` si nécessaire, puis réessayez\n",
            "fa": "پیکربندی ثبت‌شده مرجع است؛ در صورت نیاز `idleleo xray api enable` را اجرا و دوباره تلاش کنید\n",
            "ru": "применённая конфигурация является источником истины; при необходимости выполните `idleleo xray api enable` и повторите\n",
            "ko": "반영된 구성이 기준입니다. 필요하면 `idleleo xray api enable`을(를) 실행한 뒤 다시 시도하세요\n",
        },
    ),
    "cli.block.aborted": (
        "aborted; nothing was changed",
        "Go CLI xray block: the operator declined the confirmation prompt.",
        {
            "en": "aborted; nothing was changed",
            "zh": "已中止，未执行任何更改",
            "fr": "interrompu ; aucun changement effectué",
            "fa": "لغو شد؛ هیچ تغییری اعمال نشد",
            "ru": "прервано; ничего не изменено",
            "ko": "중단되었습니다. 변경된 사항이 없습니다",
        },
    ),
}

# file: [(old, new, expected_count)]
PATCHES = {
    "internal/cli/cert.go": [
        ('fmt.Fprintf(opts.Out, "cert clear: %s does not exist; nothing to remove\\n", report.Dir)',
         'fmt.Fprintf(opts.Out, i18n.T(cfg.lang, "cli.cert.clear.missing"), report.Dir)', 1),
        ('fmt.Fprintln(opts.Err, "schedule config is not valid JSON")',
         'fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.cert.schedulejson"))', 1),
        ('fmt.Fprintf(opts.Err, "certificate path is unsafe or unavailable: %v\\n", err)',
         'fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.cert.path.unsafe"), err)', 1),
        ('fmt.Fprintf(opts.Err, "key path is unsafe or unavailable: %v\\n", err)',
         'fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.cert.key.unsafe"), err)', 1),
        ('fmt.Fprintf(opts.Err, "certificate status unavailable: %v\\n", err)',
         'fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.cert.status.unavailable"), err)', 1),
        ('fmt.Fprintf(opts.Err, "renewal schedule status unavailable: %v\\n", statusErr)',
         'fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.cert.renew.unavailable"), statusErr)', 1),
    ],
    "internal/cli/fail2ban.go": [
        ('fmt.Fprintln(opts.Out, "no Idleleo fail2ban manifest found; candidates:")',
         'fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.fail2ban.manifest.missing"))', 1),
    ],
    "internal/cli/flags.go": [
        ('fmt.Fprintf(opts.Err, "unknown flag: %s\\n", bad)',
         'fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.flags.unknown"), bad)', 1),
    ],
    "internal/cli/metadata.go": [
        ('fmt.Fprintf(opts.Err, "metadata import only reads %s; it never imports an arbitrary file\\n", want)',
         'fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.metadata.importonly"), want)', 1),
    ],
    "internal/cli/schedule.go": [
        ('fmt.Fprint(opts.Err, "invalid --interval\\n")',
         'fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.schedule.badInterval"))', 1),
        ('fmt.Fprintf(opts.Err, "log warning: %s\\n", rep.LogWarning)',
         'fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.schedule.logWarning"), rep.LogWarning)', 1),
    ],
    "internal/cli/stats.go": [
        ('fmt.Fprint(opts.Err, "--interval and --samples require --watch\\n")',
         'fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.usage.watch"))', 1),
        ('fmt.Fprint(opts.Err, "stats query requires root\\n")',
         'fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.notroot"))', 1),
        ('fmt.Fprint(opts.Err, "invalid --timeout\\n")',
         'fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.badTimeout"))', 1),
        ('fmt.Fprint(opts.Err, "runtime config is not valid JSON\\n")',
         'fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.runtimejson"))', 1),
        ('fmt.Fprint(opts.Err, "stats unavailable: stats/api.listen is not configured\\n")',
         'fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.nolisten"))', 1),
        ('fmt.Fprint(opts.Err, "stats query failed: "+err.Error()+"\\n")',
         'fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.stats.failed"), err.Error())', 2),
        ('fmt.Fprintf(opts.Err, "stats query failed (exit %d): %s\\n", res.ExitCode, strings.TrimSpace(res.Stderr))',
         'fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.stats.failedExit"), res.ExitCode, strings.TrimSpace(res.Stderr))', 2),
        ('fmt.Fprint(opts.Err, "stats query returned invalid JSON\\n")',
         'fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.badjson"))', 3),
        ('fmt.Fprint(opts.Err, "stats watch interrupted\\n")',
         'fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.watchInterrupted"))', 1),
        ('fmt.Fprint(opts.Err, "--interval must be between 250ms and 5m\\n")',
         'fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.usage.interval"))', 1),
        ('fmt.Fprint(opts.Err, "--samples must be an integer from 2 to 120\\n")',
         'fmt.Fprintln(opts.Err, i18n.T(cfg.lang, "cli.stats.usage.samples"))', 1),
        ('fmt.Fprintf(opts.Err, "stats --path must be a relative path inside --root (%s)\\n", err)',
         'fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.stats.usage.path"), err)', 1),
    ],
    "internal/cli/tcp.go": [
        ('fmt.Fprintf(opts.Out, "current:")',
         'fmt.Fprint(opts.Out, i18n.T(cfg.lang, "cli.tcp.current"))', 1),
        ('fmt.Fprintf(opts.Out, "Apply TCP profile %s? [y/N] ", profile)',
         'fmt.Fprintf(opts.Out, i18n.T(cfg.lang, "cli.tcp.apply.prompt"), profile)', 1),
    ],
    "internal/cli/update.go": [
        ('fmt.Fprint(opts.Err, "no Go release channel configured; run `idleleo update configure --manifest-url URL`\\n")',
         'fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.update.nochannel"))', 1),
    ],
    "internal/cli/xray.go": [
        ('fmt.Fprintf(opts.Out, "no changes: %s already uses %s\\n", preview.Ident, newUUID)',
         'fmt.Fprintf(opts.Out, i18n.T(cfg.lang, "cli.user.nochange"), preview.Ident, newUUID)', 1),
        ('fmt.Fprintln(opts.Out, "API already enabled")',
         'fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.api.already"))', 1),
        ('fmt.Fprintf(opts.Out, "API enabled at %s (inbound %s)\\n", endpoint.Server, endpoint.InboundTag)',
         'fmt.Fprintf(opts.Out, i18n.T(cfg.lang, "cli.api.enabled"), endpoint.Server, endpoint.InboundTag)', 1),
        ('fmt.Fprintf(opts.Err, "API config committed but not reachable: %v\\n", err)',
         'fmt.Fprintf(opts.Err, i18n.T(cfg.lang, "cli.api.commitUnreachable"), err)', 1),
        ('fmt.Fprint(opts.Err, "the committed config is the source of truth; run `idleleo xray api enable` if needed, then retry\\n")',
         'fmt.Fprint(opts.Err, i18n.T(cfg.lang, "cli.api.configTruth"))', 1),
    ],
    "internal/cli/xrayblock.go": [
        ('fmt.Fprintln(opts.Out, "aborted; nothing was changed")',
         'fmt.Fprintln(opts.Out, i18n.T(cfg.lang, "cli.block.aborted"))', 1),
    ],
}


def main():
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
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from translate_go import source_digest

        messages[key] = {
            "source": source,
            "context": context,
            "translations": {lang: translations[lang] for lang in LANGS},
            "reviewStatus": "unreviewed",
            "sourceHash": source_digest(source, context),
        }
        added += 1

    failures = []
    for relative, patches in PATCHES.items():
        path = os.path.join(ROOT, relative)
        source = open(path, encoding="utf-8").read()
        for old, new, expected in patches:
            found = source.count(old)
            if found != expected:
                failures.append("%s: expected %d of %r, found %d" % (relative, expected, old[:60], found))
                continue
            source = source.replace(old, new)
        if not failures:
            open(path, "w", encoding="utf-8").write(source)
    if failures:
        for failure in failures:
            print("PATCH-FAIL " + failure, file=sys.stderr)
        return 1

    with open(CATALOG, "w", encoding="utf-8") as fh:
        json.dump(catalog, fh, ensure_ascii=False, indent=2)
        fh.write("\n")

    manifest = json.load(open(MANIFEST, encoding="utf-8"))
    manifest["keys"] = sorted(set(manifest["keys"]) | set(messages))
    with open(MANIFEST, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    print("added %d catalog keys, patched %d files, catalog now %d" % (added, len(PATCHES), len(messages)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
