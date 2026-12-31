//! Lightweight CLI / REPL / TUI localization sharing the exact 12 global
//! locale codes with the Vue 3 web console (`web/src/i18n/`).

/// All 12 supported locales in cycle order.
pub const SUPPORTED_LOCALES: [&str; 12] = [
    "zh-CN", "zh-TW", "en", "ja", "ko", "es", "fr", "de", "pt-BR", "ru", "ar", "hi",
];

/// Normalize an arbitrary locale tag into one of [`SUPPORTED_LOCALES`].
pub fn normalize_locale(input: &str) -> &'static str {
    let lower = input.trim().to_ascii_lowercase();
    if lower.starts_with("zh") {
        if lower.contains("tw") || lower.contains("hk") || lower.contains("hant") {
            return "zh-TW";
        }
        return "zh-CN";
    }
    if lower.starts_with("pt") {
        return "pt-BR";
    }
    for code in SUPPORTED_LOCALES {
        if code.eq_ignore_ascii_case(&lower) {
            return code;
        }
    }
    if let Some(prefix) = lower.split('-').next() {
        for code in SUPPORTED_LOCALES {
            if code.eq_ignore_ascii_case(prefix) {
                return code;
            }
        }
    }
    "en"
}

/// Return the next locale in [`SUPPORTED_LOCALES`] for quick cycling in TUI.
pub fn next_locale(current: &str) -> &'static str {
    let norm = normalize_locale(current);
    let idx = SUPPORTED_LOCALES
        .iter()
        .position(|c| *c == norm)
        .unwrap_or(0);
    SUPPORTED_LOCALES[(idx + 1) % SUPPORTED_LOCALES.len()]
}

/// Look up a localized string for CLI/REPL/TUI labels.
pub fn tr(locale: &str, key: &str) -> &'static str {
    match normalize_locale(locale) {
        "zh-CN" => tr_zh_cn(key),
        "zh-TW" => tr_zh_tw(key),
        "ja" => tr_ja(key),
        "ko" => tr_ko(key),
        "es" => tr_es(key),
        "fr" => tr_fr(key),
        "de" => tr_de(key),
        "pt-BR" => tr_pt_br(key),
        "ru" => tr_ru(key),
        "ar" => tr_ar(key),
        "hi" => tr_hi(key),
        _ => tr_en(key),
    }
}

fn tr_zh_cn(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec 主动防御作战台",
        "kpi_requests" => "请求总数",
        "kpi_tarpit" => "焦油坑诱捕",
        "kpi_blocked" => "硬拦截",
        "kpi_honey" => "诱饵命中",
        "kpi_latency" => "平均/最大延迟",
        "events_title" => "最近 OCSF 安全事件",
        "sessions_title" => "活跃 / 微隔离会话",
        "col_action" => "动作",
        "col_stage" => "阶段",
        "col_path" => "路径 / MCP",
        "col_session" => "会话",
        "col_latency" => "延迟",
        "col_rules" => "命中规则",
        "col_mode" => "模式",
        "col_risk" => "风险",
        "col_tools" => "工具链",
        "footer_keys" => "[p] 熔断  [r] 刷新/重载  [t] 主题  [l] 语言  [q] 退出",
        "source_live" => "实时 IPC",
        "source_offline" => "离线 SQLite",
        "theme_dark" => "深色",
        "theme_light" => "浅色",
        "no_events" => "暂无安全事件记录",
        "no_sessions" => "暂无活跃会话",
        "repl_welcome" => "MateSec 交互式防御终端（输入 /help 查看命令，/quit 退出）",
        _ => tr_en(key),
    }
}

fn tr_zh_tw(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec 主動防禦作戰台",
        "kpi_requests" => "請求總數",
        "kpi_tarpit" => "焦油坑誘捕",
        "kpi_blocked" => "硬攔截",
        "kpi_honey" => "誘餌命中",
        "kpi_latency" => "平均/最大延遲",
        "events_title" => "最近 OCSF 安全事件",
        "sessions_title" => "活躍 / 微隔離會話",
        "col_action" => "動作",
        "col_stage" => "階段",
        "col_path" => "路徑 / MCP",
        "col_session" => "會話",
        "col_latency" => "延遲",
        "col_rules" => "命中規則",
        "col_mode" => "模式",
        "col_risk" => "風險",
        "col_tools" => "工具鏈",
        "footer_keys" => "[p] 熔斷  [r] 重新整理  [t] 主題  [l] 語言  [q] 退出",
        "source_live" => "即時 IPC",
        "source_offline" => "離線 SQLite",
        "theme_dark" => "深色",
        "theme_light" => "淺色",
        "no_events" => "尚無安全事件記錄",
        "no_sessions" => "尚無活躍會話",
        "repl_welcome" => "MateSec 互動式防禦終端（輸入 /help 查看指令，/quit 退出）",
        _ => tr_en(key),
    }
}

fn tr_en(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec Active Defense War Room",
        "kpi_requests" => "Requests",
        "kpi_tarpit" => "Tarpitted",
        "kpi_blocked" => "Blocked",
        "kpi_honey" => "Honey-LOOT",
        "kpi_latency" => "Avg/Max Latency",
        "events_title" => "Recent OCSF Security Events",
        "sessions_title" => "Active / Isolated Sessions",
        "col_action" => "Action",
        "col_stage" => "Stage",
        "col_path" => "Path / MCP",
        "col_session" => "Session",
        "col_latency" => "Latency",
        "col_rules" => "Rules",
        "col_mode" => "Mode",
        "col_risk" => "Risk",
        "col_tools" => "Tools",
        "footer_keys" => "[p] Panic  [r] Refresh/Reload  [t] Theme  [l] Lang  [q] Quit",
        "source_live" => "LIVE IPC",
        "source_offline" => "OFFLINE SQLITE",
        "theme_dark" => "DARK",
        "theme_light" => "LIGHT",
        "no_events" => "No events recorded yet.",
        "no_sessions" => "No active sessions.",
        "repl_welcome" => "MateSec interactive defense REPL (type /help for commands, /quit to exit)",
        _ => "?",
    }
}

fn tr_ja(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec 能動防御コンソール",
        "kpi_requests" => "リクエスト",
        "kpi_tarpit" => "ターピット",
        "kpi_blocked" => "遮断",
        "kpi_honey" => "おとり検知",
        "kpi_latency" => "平均/最大遅延",
        "events_title" => "最近の OCSF イベント",
        "sessions_title" => "セッション / 隔離",
        "col_action" => "判定",
        "col_stage" => "段階",
        "col_path" => "パス / MCP",
        "col_session" => "セッション",
        "col_latency" => "遅延",
        "col_rules" => "ルール",
        "col_mode" => "状態",
        "col_risk" => "危険度",
        "col_tools" => "ツール",
        "footer_keys" => "[p] 緊急遮断  [r] 更新  [t] テーマ  [l] 言語  [q] 終了",
        "source_live" => "LIVE IPC",
        "source_offline" => "OFFLINE DB",
        "theme_dark" => "ダーク",
        "theme_light" => "ライト",
        "no_events" => "イベントなし",
        "no_sessions" => "セッションなし",
        "repl_welcome" => "MateSec 対話型防御 REPL (/help で一覧、/quit で終了)",
        _ => tr_en(key),
    }
}

fn tr_ko(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec 능동 방어 콘솔",
        "kpi_requests" => "전체 요청",
        "kpi_tarpit" => "타르핏",
        "kpi_blocked" => "차단됨",
        "kpi_honey" => "미끼 탐지",
        "kpi_latency" => "평균/최대 지연",
        "events_title" => "최근 OCSF 보안 이벤트",
        "sessions_title" => "활성 / 격리 세션",
        "col_action" => "조치",
        "col_stage" => "단계",
        "col_path" => "경로 / MCP",
        "col_session" => "세션",
        "col_latency" => "지연",
        "col_rules" => "규칙",
        "col_mode" => "모드",
        "col_risk" => "위험",
        "col_tools" => "도구",
        "footer_keys" => "[p] 긴급차단  [r] 새로고침  [t] 테마  [l] 언어  [q] 종료",
        "source_live" => "LIVE IPC",
        "source_offline" => "OFFLINE DB",
        "theme_dark" => "다크",
        "theme_light" => "라이트",
        "no_events" => "이벤트 없음",
        "no_sessions" => "세션 없음",
        "repl_welcome" => "MateSec 대화형 방어 REPL (/help 도움말, /quit 종료)",
        _ => tr_en(key),
    }
}

fn tr_es(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec Sala de Defensa Activa",
        "kpi_requests" => "Solicitudes",
        "kpi_tarpit" => "Tarpit",
        "kpi_blocked" => "Bloqueadas",
        "kpi_honey" => "Honey-LOOT",
        "kpi_latency" => "Lat. prom./máx.",
        "events_title" => "Eventos OCSF recientes",
        "sessions_title" => "Sesiones activas / aisladas",
        "footer_keys" => "[p] Pánico  [r] Actualizar  [t] Tema  [l] Idioma  [q] Salir",
        "theme_dark" => "OSCURO",
        "theme_light" => "CLARO",
        "no_events" => "Sin eventos registrados.",
        "no_sessions" => "Sin sesiones activas.",
        _ => tr_en(key),
    }
}

fn tr_fr(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec Défense Active",
        "kpi_requests" => "Requêtes",
        "kpi_tarpit" => "Tarpit",
        "kpi_blocked" => "Bloquées",
        "kpi_honey" => "Honey-LOOT",
        "kpi_latency" => "Lat. moy./max.",
        "events_title" => "Événements OCSF récents",
        "sessions_title" => "Sessions actives / isolées",
        "footer_keys" => "[p] Panique  [r] Actualiser  [t] Thème  [l] Langue  [q] Quitter",
        "theme_dark" => "SOMBRE",
        "theme_light" => "CLAIR",
        "no_events" => "Aucun événement.",
        "no_sessions" => "Aucune session.",
        _ => tr_en(key),
    }
}

fn tr_de(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec Aktive Verteidigung",
        "kpi_requests" => "Anfragen",
        "kpi_tarpit" => "Tarpit",
        "kpi_blocked" => "Blockiert",
        "kpi_honey" => "Honey-LOOT",
        "kpi_latency" => "Latenz Ø/Max",
        "events_title" => "Aktuelle OCSF-Ereignisse",
        "sessions_title" => "Aktive / isolierte Sitzungen",
        "footer_keys" => "[p] Not-Aus  [r] Neu laden  [t] Design  [l] Sprache  [q] Ende",
        "theme_dark" => "DUNKEL",
        "theme_light" => "HELL",
        "no_events" => "Keine Ereignisse.",
        "no_sessions" => "Keine Sitzungen.",
        _ => tr_en(key),
    }
}

fn tr_pt_br(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec Defesa Ativa",
        "kpi_requests" => "Requisições",
        "kpi_tarpit" => "Tarpit",
        "kpi_blocked" => "Bloqueadas",
        "kpi_honey" => "Honey-LOOT",
        "kpi_latency" => "Lat. méd./máx.",
        "events_title" => "Eventos OCSF recentes",
        "sessions_title" => "Sessões ativas / isoladas",
        "footer_keys" => "[p] Pânico  [r] Atualizar  [t] Tema  [l] Idioma  [q] Sair",
        "theme_dark" => "ESCURO",
        "theme_light" => "CLARO",
        "no_events" => "Nenhum evento.",
        "no_sessions" => "Nenhuma sessão.",
        _ => tr_en(key),
    }
}

fn tr_ru(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec Активная защита",
        "kpi_requests" => "Запросы",
        "kpi_tarpit" => "Тарпит",
        "kpi_blocked" => "Блокировано",
        "kpi_honey" => "Honey-LOOT",
        "kpi_latency" => "Ср./макс. мкс",
        "events_title" => "Последние события OCSF",
        "sessions_title" => "Активные / изолированные сессии",
        "footer_keys" => "[p] Паника  [r] Обновить  [t] Тема  [l] Язык  [q] Выход",
        "theme_dark" => "ТЁМНАЯ",
        "theme_light" => "СВЕТЛАЯ",
        "no_events" => "Событий нет.",
        "no_sessions" => "Сессий нет.",
        _ => tr_en(key),
    }
}

fn tr_ar(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec غرفة عمليات الدفاع النشط",
        "kpi_requests" => "الطلبات",
        "kpi_tarpit" => "مصيدة",
        "kpi_blocked" => "محظور",
        "kpi_honey" => "Honey-LOOT",
        "kpi_latency" => "متوسط/أقصى",
        "events_title" => "أحدث أحداث OCSF",
        "sessions_title" => "الجلسات النشطة / المعزولة",
        "footer_keys" => "[p] طوارئ  [r] تحديث  [t] مظهر  [l] لغة  [q] خروج",
        "theme_dark" => "داكن",
        "theme_light" => "فاتح",
        "no_events" => "لا توجد أحداث.",
        "no_sessions" => "لا توجد جلسات.",
        _ => tr_en(key),
    }
}

fn tr_hi(key: &str) -> &'static str {
    match key {
        "tui_title" => "MateSec सक्रिय रक्षा कंसोल",
        "kpi_requests" => "अनुरोध",
        "kpi_tarpit" => "टारपिट",
        "kpi_blocked" => "ब्लॉक",
        "kpi_honey" => "Honey-LOOT",
        "kpi_latency" => "औसत/अधिकतम",
        "events_title" => "हालिया OCSF घटनाएँ",
        "sessions_title" => "सक्रिय / अलग किए गए सत्र",
        "footer_keys" => "[p] पैनिक  [r] रीफ्रेश  [t] थीम  [l] भाषा  [q] बाहर",
        "theme_dark" => "डार्क",
        "theme_light" => "लाइट",
        "no_events" => "कोई घटना नहीं।",
        "no_sessions" => "कोई सत्र नहीं।",
        _ => tr_en(key),
    }
}
