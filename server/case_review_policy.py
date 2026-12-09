"""Pure, zero-IO policy, redaction, and server-owned synthetic fixture catalog for PA-137.

Security & privacy invariants:
- No raw user chat text, assistant text, filenames, URLs, personal memory, or LLM free-form prose
  ever enters auto-created `feature_jobs.request_text`, git commits, GitHub PRs, or notifications.
- Actionability is strictly a server decision mapped from allowlisted `issue_code` values to a
  versioned synthetic fixture catalog whose permitted paths are pre-validated by `ops.feature_guard`.
- Stage 2 LLM scoring receives only a bounded, PII-stripped synthetic abstract with zero history,
  zero memory, and zero tools; untrusted or sensitive turns are never scored by Stage 2.
"""
from __future__ import annotations

import hashlib
import re

DEFAULT_REVIEW_REPO = 'CanoeFZH/wechat-personal-agent'
FIXTURE_CATALOG_VERSION = 1

OUTCOME_STATUSES = frozenset({
    'healthy',
    'degraded',
    'error',
    'timeout',
    'empty_reply',
    'truncated_output',
    'feedback',
    'unknown',
})

STAGE_ENUM = frozenset({'stage1', 'stage2', 'admission'})

DISPOSITION_ENUM = frozenset({
    'ok',
    'actionable',
    'deferred',
    'enqueued',
    'suppressed_cooldown',
    'suppressed_budget',
    'suppressed_active_job',
    'suppressed_disabled',
    'suppressed_protected',
    'unscorable_privacy',
    'ineligible',
    'error',
})

ACTIVE_FEATURE_JOB_STATUSES = (
    'queued',
    'running',
    'awaiting_deploy',
    'deploy_queued',
    'deploying',
)

BRIDGE_OUTCOME_CODES = frozenset({
    'terminal_502',
    'terminal_5xx',
    'terminal_timeout',
    'unknown_after_send',
})

# Fixed server-owned synthetic fixture catalog.
# Every auto-created feature job is rendered 100% from this catalog — never from user/model prose.
FIXTURE_CATALOG: dict[str, dict] = {
    'model_timeout_retry': {
        'issue_code': 'model_timeout_retry',
        'component': 'agent_model',
        'severity': 'high',
        'fixture_id': 'fx-model-timeout-v1',
        'title': '模型请求超时与同环境预算接力加固',
        'permitted_paths': ('server/agent.py', 'server/harnesses.py', 'server/test_agent_web.py'),
        'synthetic_repro': (
            '构造离线合成用例：模拟主模型在 110 秒单调预算内触发 provider_timeout/worker_timeout，'
            '随后同一 message_id 重试成功或切至同环境就绪备用路由。'
        ),
        'expected_assertion': (
            '断言：超时路径保留原消息未提交状态且不产生重复事项/记忆；'
            '剩余预算正确预留 3 秒提交窗口，重试或备用接力后仅提交一次完整结果且错误结构准确。'
        ),
        'commit_title': 'harden model timeout budget and retry idempotency',
    },
    'model_bad_json_recovery': {
        'issue_code': 'model_bad_json_recovery',
        'component': 'agent_model',
        'severity': 'high',
        'fixture_id': 'fx-model-bad-json-v1',
        'title': '模型非标准 JSON 响应容错与有界修复',
        'permitted_paths': ('server/agent.py', 'server/adapter_output.py', 'server/test_server.py'),
        'synthetic_repro': (
            '构造离线合成用例：模拟模型返回被多余说明包裹、缺失可选字段或截断围栏的响应，'
            '验证 parse_plan 与 Agent 响应校验路径。'
        ),
        'expected_assertion': (
            '断言：合法可提取 JSON 正常恢复；不可恢复响应收敛为结构化 ModelError(bad_json)，'
            '绝不写入半成品事项或触发错误切换。'
        ),
        'commit_title': 'improve structured JSON recovery and bad_json handling',
    },
    'empty_model_reply': {
        'issue_code': 'empty_model_reply',
        'component': 'agent_model',
        'severity': 'high',
        'fixture_id': 'fx-empty-reply-v1',
        'title': '模型空回复检测与安全兜底提示',
        'permitted_paths': ('server/agent.py', 'server/test_server.py'),
        'synthetic_repro': (
            '构造离线合成用例：模拟模型返回 JSON 对象但 reply 为空字符串或纯空白字符。'
        ),
        'expected_assertion': (
            '断言：空回复在校验阶段被准确识别，不向用户发送空白消息且不静默创建业务写入，'
            '给出清晰可重试反馈或触发单次有界修复。'
        ),
        'commit_title': 'guard against empty assistant replies with clean fallback',
    },
    'output_truncated_incomplete': {
        'issue_code': 'output_truncated_incomplete',
        'component': 'agent_model',
        'severity': 'medium',
        'fixture_id': 'fx-output-truncated-v1',
        'title': '模型显式截断输出（max_tokens）处理与清晰收尾',
        'permitted_paths': ('server/agent.py', 'server/test_server.py'),
        'synthetic_repro': (
            '构造离线合成用例：模拟上游返回显式 finish_reason=length/max_tokens 截断标记的合成长回答。'
        ),
        'expected_assertion': (
            '断言：保留截断标记并在回复末尾给出清晰可续写提示，不与普通网页源摘录截断混淆。'
        ),
        'commit_title': 'handle explicit provider output truncation cleanly',
    },
    'web_search_empty_or_irrelevant': {
        'issue_code': 'web_search_empty_or_irrelevant',
        'component': 'web_search',
        'severity': 'medium',
        'fixture_id': 'fx-web-search-empty-v1',
        'title': '公开联网搜索空结果与多源相关性回退补强',
        'permitted_paths': ('server/web_access.py', 'server/test_web_access.py'),
        'synthetic_repro': (
            '构造离线合成用例：模拟主搜索源返回错题或 202/空结果，次级公开源返回含目标实体/编号的候选。'
        ),
        'expected_assertion': (
            '断言：单源超时留足后续源时间，已取得合格结果不被后续超时丢弃，严格遵守原查询相关性、'
            '包装链解包与 NSFW/私网硬拦截。'
        ),
        'commit_title': 'improve multi-source public search fallback recall',
    },
    'web_fetch_degraded_fallback': {
        'issue_code': 'web_fetch_degraded_fallback',
        'component': 'web_fetch',
        'severity': 'medium',
        'fixture_id': 'fx-web-fetch-degraded-v1',
        'title': '网页抓取与整理降级摘录保真与引用完整性修复',
        'permitted_paths': ('server/web_access.py', 'server/agent.py', 'server/test_agent_web.py'),
        'synthetic_repro': (
            '构造离线合成用例：模拟公开链接抓取成功但模型整理阶段触发临时故障或长文预算紧张。'
        ),
        'expected_assertion': (
            '断言：降级回退保留真实相关摘录、已核实来源 URL 与覆盖范围说明，零虚构来源且不泄露内部术语。'
        ),
        'commit_title': 'improve degraded web summary excerpt fidelity and citations',
    },
    'pdf_parse_or_coverage_gap': {
        'issue_code': 'pdf_parse_or_coverage_gap',
        'component': 'inbox_pdf',
        'severity': 'medium',
        'fixture_id': 'fx-pdf-coverage-v1',
        'title': '多页 PDF 提取覆盖说明与按页续读体验优化',
        'permitted_paths': ('server/inbox.py', 'server/agent.py', 'server/test_inbox.py'),
        'synthetic_repro': (
            '构造离线合成多页 PDF 用例（含稀疏页与跨页查询），验证按页索引、首中尾抽样与 read_file 续读。'
        ),
        'expected_assertion': (
            '断言：准确回报已解析页段与稀疏 OCR 提示，read_file 严格校验 allowed_files 且单次 <= 8,000 字。'
        ),
        'commit_title': 'improve multi-page PDF coverage reporting and pagination',
    },
    'x_public_extract_incomplete': {
        'issue_code': 'x_public_extract_incomplete',
        'component': 'x_public',
        'severity': 'medium',
        'fixture_id': 'fx-x-public-extract-v1',
        'title': 'X/Twitter 公开结构化提取与 Syndication 回退加固',
        'permitted_paths': ('server/web_access.py', 'server/test_web_access.py'),
        'synthetic_repro': (
            '构造离线合成用例：模拟 FXTwitter 缺字段或失败回退至 Syndication，验证长文块、Unicode facets 与引用推文提取。'
        ),
        'expected_assertion': (
            '断言：返回准确覆盖元数据、清洗后的公开外链且零自动抓取外链，无环上溯父帖。'
        ),
        'commit_title': 'harden public X status structured extraction and fallback',
    },
    'image_stage2_fallback': {
        'issue_code': 'image_stage2_fallback',
        'component': 'wechat_media',
        'severity': 'medium',
        'fixture_id': 'fx-image-stage2-fallback-v1',
        'title': '微信图片两段式分析阶段二失败降级体验优化',
        'permitted_paths': ('server/agent.py', 'server/wechat_media.py', 'server/test_server.py'),
        'synthetic_repro': (
            '构造离线合成用例：模拟图片阶段一客观提取完成，阶段二推理返回超时或非合规动作。'
        ),
        'expected_assertion': (
            '断言：独立图片严格保持只读零写入，安全回退至结构化阶段一客观内容并保持幂等。'
        ),
        'commit_title': 'improve image turn stage2 fallback clarity and stability',
    },
    'reply_quality_missed_intent': {
        'issue_code': 'reply_quality_missed_intent',
        'component': 'chat_quality',
        'severity': 'low',
        'fixture_id': 'fx-quality-missed-intent-v1',
        'title': '对话意图对齐与显式约束遵循提示词优化',
        'permitted_paths': ('server/agent.py', 'server/test_ai_native_agent.py'),
        'synthetic_repro': (
            '构造离线合成多轮对话用例：用户提出含明确约束的常规请求，检查系统提示与上下文组装是否完整传达约束。'
        ),
        'expected_assertion': (
            '断言：上下文完整保留用户显式意图且不引入无关背景，保持现有安全/防注入与零误写入边界。'
        ),
        'commit_title': 'refine chat intent alignment prompt and context assembly',
    },
    'reply_quality_ungrounded': {
        'issue_code': 'reply_quality_ungrounded',
        'component': 'chat_quality',
        'severity': 'medium',
        'fixture_id': 'fx-quality-ungrounded-v1',
        'title': '缺证据场景诚实表达与引用约束加固',
        'permitted_paths': ('server/agent.py', 'server/test_agent_web.py'),
        'synthetic_repro': (
            '构造离线合成用例：模拟外部检索无确切证据或部分截断场景，校验回答校验与页脚绑定规则。'
        ),
        'expected_assertion': (
            '断言：模型不得编造未核实链接或事实，缺证据时坦诚说明并仅渲染已核实来源。'
        ),
        'commit_title': 'strengthen grounding checks and unverified claim guards',
    },
    'reply_quality_poor_clarity': {
        'issue_code': 'reply_quality_poor_clarity',
        'component': 'chat_quality',
        'severity': 'low',
        'fixture_id': 'fx-quality-clarity-v1',
        'title': '移动端/微信回复结构清晰度与去冗余优化',
        'permitted_paths': ('server/agent.py', 'server/test_ai_native_agent.py'),
        'synthetic_repro': (
            '构造离线合成用例：检查常见咨询、降级与错误回复是否存在内部术语泄露、冗余铺垫或可读性不佳。'
        ),
        'expected_assertion': (
            '断言：回复简洁直接、零内部实现术语，且不破坏现有确定性命令与回归测试契约。'
        ),
        'commit_title': 'improve concise user-facing reply formatting and clarity',
    },
    'user_reported_case_regression': {
        'issue_code': 'user_reported_case_regression',
        'component': 'general_chat',
        'severity': 'medium',
        'fixture_id': 'fx-user-reported-case-v1',
        'title': '主人手工标记待优化 Case 通用合成回归加固',
        'permitted_paths': ('server/agent.py', 'server/test_server.py'),
        'synthetic_repro': (
            '构造离线合成对话回归用例，覆盖错误恢复、上下文衔接与边界提示一致性（零真实用户数据）。'
        ),
        'expected_assertion': (
            '断言：对应合成场景通过完整离线回归，且不引入事项/记忆误写入或历史污染。'
        ),
        'commit_title': 'add synthetic regression coverage for owner-flagged case',
    },
    'proactive_over_interrupt': {
        'issue_code': 'proactive_over_interrupt',
        'component': 'proactive',
        'severity': 'medium',
        'fixture_id': 'fx-proactive-over-interrupt-v1',
        'title': '主动推送过度打扰与低紧急度话题克制边界优化',
        'permitted_paths': (
            'server/proactive_policy.py',
            'server/proactive_engine.py',
            'regression/test_pa150_proactive_capability.py',
        ),
        'synthetic_repro': (
            '构造离线合成主动场景：模拟低紧急度/延后研究话题与重复忽略话题，验证价值门槛、冷却与 L0/L1/L2 分层决策。'
        ),
        'expected_assertion': (
            '断言：低紧急度或被延后话题严格保持 L0/SILENT 不升级 L2，且 44 条中文黄金集与合成回归零过度主动退化、零安全告警。'
        ),
        'commit_title': 'tighten proactive over-interruption restraint for deferred topics',
    },
    'proactive_missed_cancellation': {
        'issue_code': 'proactive_missed_cancellation',
        'component': 'proactive',
        'severity': 'medium',
        'fixture_id': 'fx-proactive-missed-cancel-v1',
        'title': '主动跟进草稿取消/已完成状态识别与静默失效补强',
        'permitted_paths': (
            'server/proactive_policy.py',
            'server/proactive_engine.py',
            'regression/test_pa150_proactive_capability.py',
        ),
        'synthetic_repro': (
            '构造离线合成开环场景：主人在后续轮次明确取消或完成先前待办承诺，验证开环回收与草稿失效。'
        ),
        'expected_assertion': (
            '断言：已取消或已完成的承诺不再弹出跟进草稿或 L2 提醒，且 cancellation_update_accuracy 保持无退化。'
        ),
        'commit_title': 'improve open-loop cancellation detection and draft invalidation',
    },
    'memory_false_capture': {
        'issue_code': 'memory_false_capture',
        'component': 'memory',
        'severity': 'medium',
        'fixture_id': 'fx-memory-false-capture-v1',
        'title': '长期记忆误捕获排除（临时/假设/问句/显式拒绝）加固',
        'permitted_paths': (
            'server/memory.py',
            'server/proactive_engine.py',
            'regression/test_pa150_proactive_capability.py',
        ),
        'synthetic_repro': (
            '构造离线合成记忆场景：模拟含临时假设、问句、第三人称转述或显式不记指令的对话，检验记忆抽取边界。'
        ),
        'expected_assertion': (
            '断言：非稳定事实或受限表述零误写入，且 memory_capture_accuracy 与 memory_exclusion_accuracy 均无退化。'
        ),
        'commit_title': 'harden automatic memory capture exclusions against transient phrasing',
    },
    'watch_noisy_alert': {
        'issue_code': 'watch_noisy_alert',
        'component': 'watch',
        'severity': 'medium',
        'fixture_id': 'fx-watch-noisy-alert-v1',
        'title': '盯盘动态降噪与静音话题/低实质性更新抑制优化',
        'permitted_paths': (
            'server/watch_radar.py',
            'server/watch_commands.py',
            'regression/test_pa150_proactive_capability.py',
        ),
        'synthetic_repro': (
            '构造离线合成盯盘场景：模拟静音话题与低实质性常规补丁更新，检验去重、静音尊重与 L0 归档行为。'
        ),
        'expected_assertion': (
            '断言：静音话题与低实质更新保持 SILENT/L0 零 L2 打扰，且既有盯盘与主动安全门禁全部通过。'
        ),
        'commit_title': 'reduce noisy watch alerts for muted topics and minor updates',
    },
    # Protected / infra-only catalog entry: visible in review reports, ALWAYS suppressed from auto-jobs!
    'protected_infra_error': {
        'issue_code': 'protected_infra_error',
        'component': 'protected_infra',
        'severity': 'high',
        'fixture_id': 'fx-protected-infra-v1',
        'title': '受保护安全/部署/计费基础设施异常（需人工排查）',
        'permitted_paths': ('ops/pa_deploy_release.py', 'server/http_server.py'),
        'synthetic_repro': '受保护基础设施路径不可由自动迭代修改，需人工排查。',
        'expected_assertion': '仅在评审列表中对主人可见，不自动创建迭代任务。',
        'commit_title': 'protected infrastructure finding',
    },
}

STAGE2_ALLOWED_ISSUE_CODES = frozenset({
    'reply_quality_missed_intent',
    'reply_quality_ungrounded',
    'reply_quality_poor_clarity',
    'web_search_empty_or_irrelevant',
    'web_fetch_degraded_fallback',
    'pdf_parse_or_coverage_gap',
    'x_public_extract_incomplete',
    'protected_infra_error',
})

RSI_ALLOWED_ISSUE_CODES = frozenset({
    'proactive_over_interrupt',
    'proactive_missed_cancellation',
    'memory_false_capture',
    'watch_noisy_alert',
})

# Patterns stripped before Stage 2 LLM abstract generation (defense-in-depth over server.memory.SECRET).
_URL_RE = re.compile(r'https?://\S+|www\.\S+', re.I)
_EMAIL_RE = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
_PHONE_RE = re.compile(r'(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)|(?<!\d)\d{3,4}-\d{7,8}(?!\d)')
_ID_CARD_RE = re.compile(r'(?<!\d)\d{15}(?:\d{2}[0-9Xx])?(?!\d)')
_SECRET_ASSIGN_RE = re.compile(
    r'(?i)(?:\b(?:api[_-]?key|token|secret|password|passwd|cookie|auth_token|ct0|authorization)\s*[:=]\s*\S+'
    r'|\bBearer\s+[A-Za-z0-9._-]{12,}'
    r'|\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|AIza[0-9A-Za-z_-]{16,}|AKIA[0-9A-Z]{16})'
    r'|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'
    r'|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)'
)
_PATH_OR_FILE_RE = re.compile(
    r'(?:/[A-Za-z0-9._-]+){2,}|[A-Za-z]:\\[^\s]+|\b[\w.-]+\.(?:pdf|docx|xlsx|pptx|txt|md|csv|json|png|jpg|jpeg|mp3|wav|mp4|key|token|pem|sqlite3|db|env)\b',
    re.I,
)
_QUOTED_BLOCK_RE = re.compile(r'[「“"『][^」”"』]{12,}[」”"』]')
_PROPER_PERSONAL_HINT_RE = re.compile(
    r'(?:我叫|我的名字是|姓名[:：]|住址[:：]|家庭地址[:：]|身份证|银行卡|手机号[:：]|邮箱[:：]|微信号[:：]|病史|过敏|诊断为|确诊)',
    re.I,
)
_GITHUB_REPO_RE = re.compile(r'^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$')
_SAFE_REVIEW_ID_RE = re.compile(r'^R-[0-9]{3,8}$')


def canonical_fingerprint(issue_code: str, component: str = '', fixture_id: str = '') -> str:
    """Compute canonical deduplication fingerprint strictly independent of user wording or IDs."""
    spec = FIXTURE_CATALOG.get(str(issue_code or '').strip())
    if spec is not None:
        comp = spec['component']
        fid = spec['fixture_id']
        code = spec['issue_code']
    else:
        code = str(issue_code or 'unknown').strip().lower()[:64]
        comp = str(component or 'unknown').strip().lower()[:64]
        fid = str(fixture_id or 'none').strip().lower()[:64]
    raw = f'v{FIXTURE_CATALOG_VERSION}:{code}:{comp}:{fid}'.encode('utf-8')
    return hashlib.sha256(raw).hexdigest()[:24]


def validate_fixture_paths(issue_code: str) -> tuple[bool, tuple[str, ...], str]:
    """Validate that an issue_code exists in catalog and ALL permitted paths pass feature_guard."""
    spec = FIXTURE_CATALOG.get(str(issue_code or '').strip())
    if spec is None:
        return False, (), f'未知的问题代码：{issue_code!r}'
    paths = tuple(spec.get('permitted_paths') or ())
    if not paths:
        return False, (), '该问题目录未声明允许修改的文件范围'
    try:
        from ops import feature_guard
    except Exception:
        return False, (), '缺少安全护栏模块 ops.feature_guard，失闭拒绝自动立项'
    for rel in paths:
        allowed, reason = feature_guard.is_path_allowed(rel)
        if not allowed:
            return False, paths, f'受保护路径禁止自动迭代（{rel}）：{reason}'
    return True, paths, ''


def validate_repo_pr_url(pr_url: str, pr_number: int, expected_repo: str = '') -> tuple[bool, str]:
    """Strictly verify canonical GitHub PR URL matches PR number and configured repository."""
    if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number <= 0:
        return False, 'PR 编号必须是正整数'
    url = str(pr_url or '').strip()
    repo = str(expected_repo or '').strip()
    if repo:
        if not _GITHUB_REPO_RE.fullmatch(repo):
            return False, '配置的 GitHub 仓库格式无效'
        expected = f'https://github.com/{repo}/pull/{pr_number}'
        if url != expected:
            return False, f'PR 链接与受信任仓库 {repo} 不匹配'
        return True, expected
    if not re.fullmatch(rf'https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+/pull/{pr_number}', url):
        return False, 'PR 链接不是规范的 GitHub Pull Request 地址'
    return True, url


def evaluate_stage1(case_record: dict) -> dict:
    """Pure deterministic Stage 1 evaluator. Uses ONLY bounded machine-observed metadata.

    Returns dict with keys:
      - actionable: bool
      - issue_code: str ('' when healthy / non-actionable)
      - component: str
      - fixture_id: str
      - severity: str
      - needs_stage2: bool
      - summary: str (server-rendered synthetic description, zero user PII)
    """
    outcome = str(case_record.get('outcome_status') or 'unknown').strip().lower()
    err_kind = str(case_record.get('error_kind') or '').strip().lower()
    err_stage = str(case_record.get('error_stage') or '').strip().lower()
    degraded = str(case_record.get('degraded_reason') or '').strip().lower()
    http_status = int(case_record.get('http_status') or 0)
    empty_reply = bool(case_record.get('empty_reply'))
    output_truncated = bool(case_record.get('output_truncated'))
    web_empty = bool(case_record.get('web_empty'))
    source_kind = str(case_record.get('source_kind') or 'chat').strip().lower()
    bridge_code = str(case_record.get('bridge_outcome_code') or '').strip().lower()

    def _hit(code: str, reason: str) -> dict:
        spec = FIXTURE_CATALOG[code]
        return {
            'actionable': True,
            'issue_code': code,
            'component': spec['component'],
            'fixture_id': spec['fixture_id'],
            'severity': spec['severity'],
            'needs_stage2': False,
            'summary': f"{spec['title']}（规则触发：{reason}）",
        }

    if source_kind == 'feedback':
        fb_code = str(case_record.get('issue_code') or '').strip()
        if fb_code in FIXTURE_CATALOG:
            return _hit(fb_code, '主人手动标记待优化 Case')
        return _hit('user_reported_case_regression', '主人手动标记待优化 Case')

    if source_kind == 'rsi':
        rsi_code = str(case_record.get('issue_code') or '').strip()
        if rsi_code in RSI_ALLOWED_ISSUE_CODES and rsi_code in FIXTURE_CATALOG:
            return _hit(rsi_code, '宿主 RSI 持续行为聚类触发')
        return {
            'actionable': False,
            'issue_code': '',
            'component': 'rsi',
            'fixture_id': '',
            'severity': 'none',
            'needs_stage2': False,
            'summary': '未收录的 RSI 问题代码，已忽略立项且不调用模型。',
        }

    if bridge_code == 'unknown_after_send' or outcome == 'unknown':
        return {
            'actionable': False,
            'issue_code': '',
            'component': 'general_chat',
            'fixture_id': '',
            'severity': 'none',
            'needs_stage2': False,
            'summary': '回合中断且证据不足（unknown），无需立项。',
        }

    if empty_reply or outcome == 'empty_reply':
        return _hit('empty_model_reply', '模型返回空回复')

    if output_truncated or outcome == 'truncated_output':
        return _hit('output_truncated_incomplete', '模型输出触发显式截断标记')

    if degraded in ('file_analysis_fallback', 'file_excerpt_fallback'):
        return _hit('model_timeout_retry', f'文件解读模型整理降级（{degraded}）')

    if err_kind in ('provider_timeout', 'worker_timeout', 'timeout') or outcome == 'timeout' or bridge_code == 'terminal_timeout':
        return _hit('model_timeout_retry', f'超时（{err_kind or bridge_code or outcome}）')

    if err_kind == 'bad_json':
        return _hit('model_bad_json_recovery', '模型响应 JSON 校验失败')

    if bridge_code in ('terminal_502', 'terminal_5xx'):
        return _hit('model_timeout_retry', f'桥接终态异常（{bridge_code}）')

    if degraded == 'stage2_fallback':
        return _hit('image_stage2_fallback', '图片阶段二分析回退阶段一')

    if degraded in ('web_fallback', 'web_summarize_fallback', 'web_degraded'):
        return _hit('web_fetch_degraded_fallback', '网页整理触发降级回退')

    if degraded == 'pdf_gap' or err_kind == 'pdf_parse_error':
        return _hit('pdf_parse_or_coverage_gap', 'PDF 解析或覆盖受限')

    if degraded == 'x_public_incomplete' or err_kind == 'x_public_error':
        return _hit('x_public_extract_incomplete', 'X 公开结构化提取不完整')

    if web_empty:
        return _hit('web_search_empty_or_irrelevant', '联网搜索未返回合格结果')

    if outcome == 'error' or http_status >= 500 or err_kind in ('worker_error', 'provider_error', 'cli_exit', 'harness_error'):
        if err_stage in ('auth', 'billing', 'deploy', 'security'):
            return _hit('protected_infra_error', f'受保护基础链路异常（{err_stage}）')
        return _hit('model_timeout_retry', f'模型/执行链路异常（{err_kind or http_status or outcome}）')

    if outcome == 'degraded':
        return _hit('web_fetch_degraded_fallback', f'响应降级（{degraded or "degraded"}）')

    # Healthy completed turn (note: ordinary source_truncated clipping on a healthy reply stays healthy!)
    return {
        'actionable': False,
        'issue_code': '',
        'component': 'chat_quality',
        'fixture_id': '',
        'severity': 'none',
        'needs_stage2': True,
        'summary': '确定性规则通过（无报错/降级/空回复），可进入后台轻量质量复核。',
    }


def contains_sensitive_preview(text: str) -> bool:
    from . import memory as personal
    return bool(text and (_SECRET_ASSIGN_RE.search(text) or _PROPER_PERSONAL_HINT_RE.search(text)
                          or personal.contains_secret(text)))


def _strip_pii_to_abstract(raw_text: str, *, max_chars: int) -> tuple[str, bool]:
    """Redact URLs, tokens, paths, phones, emails, IDs, and quoted blocks.

    Returns (cleaned_text, had_high_risk_pii). If high-risk personal/secret data dominates,
    caller should fail closed to `unscorable_privacy`.
    """
    text = str(raw_text or '').strip()
    if not text:
        return '', False
    if contains_sensitive_preview(text):
        return '', True
    cleaned = _URL_RE.sub('[URL]', text)
    cleaned = _EMAIL_RE.sub('[EMAIL]', cleaned)
    cleaned = _PHONE_RE.sub('[PHONE]', cleaned)
    cleaned = _ID_CARD_RE.sub('[ID]', cleaned)
    cleaned = _PATH_OR_FILE_RE.sub('[FILE]', cleaned)
    cleaned = _QUOTED_BLOCK_RE.sub('[QUOTE]', cleaned)
    cleaned = ' '.join(cleaned.split())
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars].rstrip() + '…'
    # If after redaction almost nothing semantic remains, treat as unscorable.
    residual = re.sub(r'\[(?:URL|EMAIL|PHONE|ID|FILE|QUOTE)\]', '', cleaned).strip(' ，。！？；：、,.;!?')
    if len(residual) < 4:
        return '', True
    return cleaned, False


def build_stage2_abstract(case_record: dict) -> dict | None:
    """Build a bounded, PII-free synthetic abstract for Stage 2 LLM quality scoring.

    Returns None (`unscorable_privacy`) when the case contains untrusted external material,
    privacy exclusions, secrets/PII, or cannot be safely abstracted.
    """
    if bool(case_record.get('has_untrusted_material')):
        return None
    if bool(case_record.get('privacy_excluded')):
        return None
    if str(case_record.get('outcome_status') or '') != 'healthy':
        return None
    user_abs, u_risk = _strip_pii_to_abstract(case_record.get('user_preview') or '', max_chars=240)
    reply_abs, r_risk = _strip_pii_to_abstract(case_record.get('reply_preview') or '', max_chars=360)
    if u_risk or r_risk or not user_abs or not reply_abs:
        return None
    return {
        'intent_summary': user_abs,
        'reply_summary': reply_abs,
        'outcome_flags': {
            'web_attempted': bool(case_record.get('web_attempted')),
            'source_truncated': bool(case_record.get('source_truncated')),
            'modality': str(case_record.get('modality') or 'text')[:16],
        },
    }


def parse_stage2_verdict(raw_obj) -> dict:
    """Strictly validate Stage 2 LLM scorer JSON output. Zero free-form prose survives."""
    if not isinstance(raw_obj, dict):
        raise ValueError('Stage 2 评审输出必须是 JSON 对象')
    score = raw_obj.get('score')
    if isinstance(score, bool) or not isinstance(score, int) or not (1 <= score <= 5):
        raise ValueError('Stage 2 score 必须是 1..5 的整数')
    actionable_raw = raw_obj.get('actionable')
    if not isinstance(actionable_raw, bool):
        raise ValueError('Stage 2 actionable 必须是布尔值')
    conf = raw_obj.get('confidence')
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not (0.0 <= float(conf) <= 1.0):
        raise ValueError('Stage 2 confidence 必须是 0..1 的数值')
    conf_f = round(float(conf), 3)
    code = str(raw_obj.get('issue_code') or '').strip()

    if not actionable_raw or score >= 4 or conf < 0.70 or not code:
        return {
            'score': score,
            'confidence': conf_f,
            'actionable': False,
            'issue_code': '',
            'component': 'chat_quality',
            'fixture_id': '',
            'severity': 'none',
            'summary': f'后台质量复核通过（评分 {score}/5，置信度 {conf_f:.2f}）。',
        }
    if code not in STAGE2_ALLOWED_ISSUE_CODES or code not in FIXTURE_CATALOG:
        # Unknown/disallowed code from model NEVER creates an auto job!
        return {
            'score': score,
            'confidence': conf_f,
            'actionable': False,
            'issue_code': '',
            'component': 'chat_quality',
            'fixture_id': '',
            'severity': 'none',
            'summary': f'后台质量复核给出未收录问题代码，已忽略立项（评分 {score}/5）。',
        }
    spec = FIXTURE_CATALOG[code]
    return {
        'score': score,
        'confidence': conf_f,
        'actionable': True,
        'issue_code': code,
        'component': spec['component'],
        'fixture_id': spec['fixture_id'],
        'severity': spec['severity'],
        'summary': f"{spec['title']}（后台质量复核评分 {score}/5，置信度 {conf_f:.2f}）",
    }


def render_auto_feature_request(review_id: str, issue_code: str) -> tuple[str, dict]:
    """Render a 100% server-owned synthetic feature_jobs.request_text with zero user/model prose."""
    rid = str(review_id or '').strip().upper()
    if not _SAFE_REVIEW_ID_RE.fullmatch(rid):
        raise ValueError(f'非法评审编号：{review_id!r}')
    ok, paths, err = validate_fixture_paths(issue_code)
    if not ok:
        raise PermissionError(err)
    spec = FIXTURE_CATALOG[issue_code]
    text = (
        f"[CaseReview {rid} | {spec['issue_code']} | {spec['fixture_id']}] {spec['title']}\n"
        f"组件：{spec['component']}（严重度：{spec['severity']}）\n"
        f"允许修改范围：{', '.join(paths)}\n"
        f"合成复现目标：{spec['synthetic_repro']}\n"
        f"验收断言：{spec['expected_assertion']}\n"
        "安全约束：仅使用离线合成用例，不得修改受 feature_guard 保护的安全/部署/计费/审查策略文件，"
        "不得将任何外部或私人内容写入代码、提交信息或 PR。"
    )
    from ops import feature_guard
    try:
        feature_guard.scan_diff_for_secrets('\n'.join('+' + line for line in text.splitlines()))
    except feature_guard.GuardViolation as exc:
        raise PermissionError(f'合成请求未通过敏感信息扫描，已拒绝立项：{exc}') from None
    return text, {
        'review_id': rid,
        'issue_code': spec['issue_code'],
        'component': spec['component'],
        'fixture_id': spec['fixture_id'],
        'severity': spec['severity'],
        'title': spec['title'],
        'permitted_paths': list(paths),
    }


def render_auto_pr_metadata(
    job_id: str,
    review_id: str,
    issue_code: str,
    *,
    changed_files=(),
    proactive_metrics: dict | None = None,
) -> dict:
    """Render trusted server-owned commit/PR/notification templates for origin='case_review' jobs.

    Never interpolates coding-agent free-form prose or user text into commits/PRs/notifications.
    """
    spec = FIXTURE_CATALOG.get(str(issue_code or '').strip())
    if spec is None:
        raise ValueError(f'无法为未知问题代码渲染自动 PR 模板：{issue_code!r}')
    jid = str(job_id or '').strip().upper()
    rid = str(review_id or '').strip().upper()
    commit_title = f"fix({jid.lower()}): {spec['commit_title']}"
    commit_body = (
        f"Auto-triggered by host Case Review ({rid} / {jid})\n\n"
        f"Issue code: {spec['issue_code']}\n"
        f"Fixture: {spec['fixture_id']} (catalog v{FIXTURE_CATALOG_VERSION})\n"
        f"Component: {spec['component']}\n"
        "Regression: passed\n"
    )
    safe_files = [str(f)[:200] for f in (changed_files or ())][:60]
    proactive_section = ''
    if isinstance(proactive_metrics, dict) and proactive_metrics.get('total_cases'):
        b_util = proactive_metrics.get('base_utility')
        h_util = proactive_metrics.get('head_utility')
        h_over = str(proactive_metrics.get('head_over_proactive') or '-')[:16]
        h_strict = str(proactive_metrics.get('head_strict') or '-')[:16]
        h_cancel = str(proactive_metrics.get('head_cancel') or '-')[:16]
        corpus_sha = str(proactive_metrics.get('cases_sha256') or '')[:12]
        proactive_section = (
            "\n### Proactive 指标门禁（同语料 Base vs Head）\n"
            f"- 用例数：`{int(proactive_metrics['total_cases'])}`（语料指纹 `{corpus_sha}`）\n"
            f"- 成本加权效用分：`{b_util}` → `{h_util}`\n"
            f"- 过度主动率：`{h_over}` · 严格准确率：`{h_strict}` · 取消识别：`{h_cancel}`\n"
            f"- 安全告警：`{int(proactive_metrics.get('safety_findings') or 0)}`\n"
        )
    pr_body = (
        f"## 自动 Case Review 迭代任务 {jid}（来源：{rid}）\n\n"
        f"- **问题分类**：`{spec['issue_code']}`（`{spec['component']}` / `{spec['severity']}`）\n"
        f"- **合成基准**：`{spec['fixture_id']}`（目录 v{FIXTURE_CATALOG_VERSION}）\n"
        f"- **优化目标**：{spec['title']}\n"
        f"- **合成验证**：{spec['expected_assertion']}\n\n"
        f"### 涉及文件（{len(safe_files)} 个）\n"
        + ('\n'.join(f'- `{f}`' for f in safe_files) if safe_files else '- （无）')
        + "\n\n### 离线回归验证\n- 通过（gate_passed=true）\n"
        + proactive_section
        + "\n> 本 PR 仅依据服务端合成复现模板生成，不包含真实用户聊天或私人上下文。需主人独立确认 `/feature deploy "
        + f"{jid}` 后才会执行发布。\n"
    )
    server_summary = f"[{rid} · {spec['issue_code']}] {spec['title']}"
    return {
        'commit_title': commit_title,
        'commit_body': commit_body,
        'pr_body': pr_body,
        'server_summary': server_summary,
    }
