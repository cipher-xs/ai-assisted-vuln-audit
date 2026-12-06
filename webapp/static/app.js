/* AI 源码审计平台前端
 * 原生 fetch + DOM API；所有动态文本一律走 textContent / createTextNode 防 XSS。
 * 定位：AI 是协查员，页面只呈现「待核验可疑点」，真伪由人工复核决定。
 */

const $ = (id) => document.getElementById(id);
const state = {
  options: null,
  runs: [],
  current: null,
  findings: [],
  quality: null,
  selected: null,
  job: null,
  pollTimer: null,
  filterTimer: null,
};

const STATUS_TEXT = {
  unreviewed: '待复核', confirmed: '已确认', false_positive: '误报',
  need_context: '需补上下文', duplicate: '重复', fixed: '已修复',
};
const STATUS_ORDER = ['unreviewed', 'confirmed', 'false_positive', 'need_context', 'duplicate', 'fixed'];
/* 与后端 _TRANSITIONS 保持一致：前端先禁用非法转移，避免点击后 400 */
const ALLOWED_TRANSITIONS = {
  unreviewed: ['confirmed', 'false_positive', 'need_context', 'duplicate'],
  need_context: ['confirmed', 'false_positive', 'duplicate', 'unreviewed'],
  confirmed: ['confirmed', 'false_positive', 'need_context', 'duplicate', 'fixed', 'unreviewed'],
  false_positive: ['confirmed', 'false_positive', 'need_context', 'duplicate', 'unreviewed'],
  duplicate: ['confirmed', 'duplicate', 'unreviewed'],
  fixed: ['confirmed', 'fixed', 'unreviewed'],
};
const REASON_TEXT = {
  not_a_vuln: '误判为漏洞', no_reachable_sink: '无可达 sink', sanitized: '已有过滤/转义',
  test_code: '测试/示例代码', third_party: '第三方/生成代码',
  tool_misreport: '工具误报', other: '其它',
};
const GROUP_TEXT = { unique: '待核验', quarantined: '已隔离（snippet 未定位）', example_copy: '照抄示例' };
const STAGE_TEXT = { slice: '切片中', audit: '模型审计中', export: '导出报告中', done: '已完成', failed: '已失败', queued: '排队中' };
const PROVIDER_LABEL = {
  mock: 'mock · 秒级演示',
  ollama: 'ollama · 本地模型',
  claude: 'claude · 云端 API',
  deepseek: 'deepseek · 云端 API',
};
const PROVIDER_HINT = {
  mock: 'mock 仅用于秒级验证流程，标记内容为演示数据，不代表真实审计质量。',
  ollama: 'ollama 在本机 CPU 上运行，每个切片约 2–4 分钟，可中途停止后断点续跑。',
  claude: 'claude 会把源码切片发送到 Anthropic 远程 API，敏感代码请改用 ollama/mock；Key 仅从环境变量读取。',
  deepseek: 'deepseek 会把源码切片发送到 api.deepseek.com，按 token 计费；敏感代码请改用 ollama/mock。',
};
/* 白名单映射：避免把服务端任意字符串拼进 class */
const RISK_CLASS = { 高: 'risk-high', 中: 'risk-medium', 低: 'risk-low', 未知: 'risk-unknown' };
const STATUS_CLASS = {
  unreviewed: 'status-unreviewed', confirmed: 'status-confirmed',
  false_positive: 'status-false_positive', need_context: 'status-need_context',
  duplicate: 'status-duplicate', fixed: 'status-fixed',
};
const VERIFY_TEXT = {
  exact: '精确匹配', normalized: '归一化匹配', not_found: '未定位',
  example_copy: '照抄示例', '未记录': '未记录',
};
const PRIORITY_CLASS = { P1: 'P1', P2: 'P2', P3: 'P3' };

function priorityClass(value) {
  return PRIORITY_CLASS[value] || 'P3';
}

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'disabled') el.disabled = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return el;
}

async function api(path, opts) {
  const resp = await fetch(path, opts);
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const detail = (await resp.json()).detail;
      if (typeof detail === 'string') msg = detail;
      else if (detail && detail.message) msg = detail.message;
    } catch { /* 非 JSON 错误页，保留状态码 */ }
    throw new Error(msg);
  }
  return resp.json();
}

/* ---------- 通用展示 ---------- */

let toastTimer = null;
function toast(msg, action) {
  const t = $('toast');
  t.replaceChildren(h('span', {}, msg));
  if (action) {
    t.append(h('button', {
      class: 'toast-action', type: 'button',
      onclick: () => { t.classList.add('hidden'); action.onClick(); },
    }, action.label));
  }
  t.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), action ? 6000 : 3500);
}

function basename(p) {
  if (!p) return '';
  const norm = String(p).replace(/\\/g, '/');
  return norm.slice(norm.lastIndexOf('/') + 1);
}

/* 绝对路径不直接展示：只保留末两段，相对路径原样 */
function safePath(p) {
  if (!p) return '-';
  const norm = String(p).replace(/\\/g, '/');
  if (/^[A-Za-z]:/.test(norm) || norm.startsWith('/')) {
    return norm.split('/').filter(Boolean).slice(-2).join('/');
  }
  return norm;
}

function pct(value) {
  return value == null ? '—' : `${Math.round(value * 1000) / 10}%`;
}

/* 报告正文来自导出器，可能带本机 target 绝对路径；展示前统一替换掉 */
function sanitizeReport(text) {
  let out = String(text || '');
  const target = ((state.current || {}).manifest || {}).target;
  if (target) {
    out = out.split(target).join('<目标目录>');
    out = out.split(String(target).replace(/\\/g, '/')).join('<目标目录>');
  }
  return out;
}

function fmtDuration(seconds) {
  if (seconds == null || Number.isNaN(Number(seconds))) return '—';
  const s = Math.round(Number(seconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  return `${m}m ${s % 60}s`;
}

function statusOf(item) {
  const review = (item && item.review) || {};
  return review.status || 'unreviewed';
}

function statusBadge(item) {
  const review = item.review || {};
  const status = review.status || 'unreviewed';
  return h('span', { class: `badge ${STATUS_CLASS[status] || 'status-unreviewed'}` },
    `${STATUS_TEXT[status] || status}${review.stale ? ' · 证据已更新' : ''}`);
}

function riskBadge(risk) {
  return h('span', { class: `badge ${RISK_CLASS[risk] || 'risk-unknown'}` }, risk || '未知');
}

function verifyBadge(value) {
  const text = VERIFY_TEXT[value] || value || '未记录';
  let cls = 'verify-na';
  if (value === 'exact' || value === 'normalized') cls = 'verify-ok';
  else if (value === 'not_found') cls = 'verify-bad';
  return h('span', { class: `badge ${cls}` }, text);
}

/* ---------- 主题 ---------- */

function applyTheme(theme) {
  const isLight = theme === 'light';
  document.documentElement.dataset.theme = isLight ? 'light' : 'dark';
  const btn = $('btn-theme');
  if (btn) {
    btn.setAttribute('aria-pressed', isLight ? 'true' : 'false');
    btn.setAttribute('aria-label', isLight ? '切换到深色主题' : '切换到浅色主题');
    btn.title = isLight ? '切换到深色主题' : '切换到浅色主题';
  }
  const sun = $('icon-sun');
  const moon = $('icon-moon');
  if (sun && moon) {
    sun.classList.toggle('hidden', isLight);
    moon.classList.toggle('hidden', !isLight);
  }
}

function initTheme() {
  const saved = localStorage.getItem('audit-theme');
  applyTheme(saved === 'light' ? 'light' : 'dark');
  $('btn-theme').addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    localStorage.setItem('audit-theme', next);
    applyTheme(next);
  });
}

/* ---------- 侧栏 ---------- */

function isNarrow() {
  return window.matchMedia('(max-width: 960px)').matches;
}

function syncSidebarAria() {
  const expanded = isNarrow()
    ? document.body.classList.contains('nav-open')
    : !document.body.classList.contains('nav-collapsed');
  $('btn-sidebar').setAttribute('aria-expanded', expanded ? 'true' : 'false');
}

function initSidebar() {
  $('btn-sidebar').addEventListener('click', () => {
    if (isNarrow()) document.body.classList.toggle('nav-open');
    else document.body.classList.toggle('nav-collapsed');
    syncSidebarAria();
  });
  window.addEventListener('resize', () => {
    if (!isNarrow()) document.body.classList.remove('nav-open');
    syncSidebarAria();
  });
  syncSidebarAria();
}

/* ---------- 历史运行列表 ---------- */

async function loadRuns(keepSelection = true) {
  const data = await api('/api/runs');
  state.runs = data.runs || [];
  $('run-count').textContent = state.runs.length ? `${state.runs.length} 次` : '';
  const list = $('run-list');
  list.replaceChildren();
  if (!state.runs.length) {
    list.append(h('div', { class: 'run-empty' }, '还没有扫描记录'));
    return;
  }
  for (const run of state.runs) {
    const active = state.current && state.current.name === run.name;
    list.append(h('button', {
      class: `run-item${active ? ' active' : ''}`,
      type: 'button',
      onclick: () => { selectRun(run.name); closeDrawerIfNarrow(); },
    },
      h('div', { class: 'name' }, run.name),
      h('div', { class: 'sub' }, `${run.started_at || ''} · ${run.provider || '?'} · ${run.prompt || '?'}`),
      h('div', { class: 'sub' }, basename(run.target) || '历史记录'),
      h('div', { class: 'nums' },
        h('span', {}, '待核验 ', h('b', {}, run.unique_findings ?? '-')),
        h('span', {}, '切片 ', h('b', {}, run.total_chunks ?? '-')),
        h('span', {}, run.status || '-')),
    ));
  }
  if (!keepSelection) state.current = null;
}

function closeDrawerIfNarrow() {
  if (isNarrow()) {
    document.body.classList.remove('nav-open');
    syncSidebarAria();
  }
}

/* ---------- 运行详情 ---------- */

async function selectRun(name) {
  try {
    const detail = await api(`/api/runs/${encodeURIComponent(name)}`);
    state.current = detail;
    state.quality = null;
    state.selected = null;
    state.source = 'model';
    $('empty-state').classList.add('hidden');
    $('run-view').classList.remove('hidden');
    $('run-name').textContent = name;
    renderRunHeader(detail);
    renderSourceSwitch(detail);
    renderStats(detail.stats || {});
    renderBenchmark(detail.benchmark);
    buildCategoryFilter(detail.stats || {});
    $('report-md').textContent = sanitizeReport(detail.report_md || '（无报告）');
    resetDetail();
    renderCoverageSkeleton();
    await loadFindings(true);
    await loadQuality();
    await loadReviewStats();
    await loadRuns();
  } catch (e) {
    toast(`加载失败：${e.message}`);
  }
}

/* ---------- UI-1：首屏对比条（模型 vs 规则） ---------- */
function renderCompareStrip(detail) {
  const box = $('compare-strip');
  if (!box) return;
  const s = detail.sources || {};
  const model = s.model ?? 0;
  const rules = s.baseline;
  if (rules == null) {
    box.classList.add('hidden');
    return;
  }
  box.classList.remove('hidden');
  const cell = (label, value, tone) => h('div', { class: 'compare-cell' },
    h('div', { class: 'compare-label' }, label),
    h('div', { class: 'compare-value' + (tone ? ' ' + tone : '') }, String(value)),
  );
  let verdict;
  if (rules > model) {
    verdict = '结论：两条通道不一致——规则命中更多，建议优先核验「规则」视图；模型未命中不代表安全。';
  } else if (model > rules) {
    verdict = '结论：模型标记多于规则命中，但多数未通过源码校验。请以「精确匹配」与人工复核为准。';
  } else if (model === 0 && rules === 0) {
    verdict = '结论：两条通道都没有命中。注意：未送模型的切片不等于安全，请查看「覆盖与跳过」。';
  } else {
    verdict = '结论：两条通道均有命中，建议交叉核验后给出复核结论。';
  }
  box.replaceChildren(
    cell('模型发现', model, model ? '' : 'muted'),
    h('div', { class: 'compare-arrow' }, '⇄'),
    cell('规则发现', rules, rules ? 'accent' : 'muted'),
    h('div', { class: 'compare-verdict' }, verdict,
      h('button', {
        type: 'button', class: 'btn ghost', style: 'margin-left:8px',
        onclick: () => { state.source = 'baseline'; renderSourceSwitch(state.current); loadFindings(true); },
      }, '切到规则视图')),
  );
}

/* ---------- 结果来源切换：模型 / 确定性规则 ---------- */
function renderSourceSwitch(detail) {
  const box = $('source-switch');
  const sources = (detail && detail.sources) || {};
  if (sources.baseline == null) {
    box.classList.add('hidden');
    box.replaceChildren();
    return;
  }
  box.classList.remove('hidden');
  const make = (key, label, count) => h('button', {
    type: 'button',
    class: 'btn ghost' + (state.source === key ? ' active' : ''),
    style: state.source === key ? 'font-weight:600' : '',
    onclick: () => {
      if (state.source === key) return;
      state.source = key;
      renderSourceSwitch(state.current);
      loadFindings(true);
    },
  }, `${label} ${count ?? 0}`);
  box.replaceChildren(
    make('model', '模型', sources.model),
    make('baseline', '规则', sources.baseline),
  );
}

function renderRunHeader(detail) {
  const m = detail.manifest || {};
  const status = m.status || 'unknown';
  const pill = $('run-status');
  pill.textContent = status;
  pill.className = `state-pill${status === 'ok' ? ' ok' : status === 'partial' ? ' warn' : status === 'failed' ? ' bad' : ''}`;

  const target = m.target ? basename(m.target) : '历史记录（源码定位不可用）';
  const rows = [
    h('div', {}, `目标目录：${target}`),
    h('div', {}, `开始 ${m.started_at || '-'} · 结束 ${m.finished_at || '-'}`),
  ];
  if (m.error) {
    // 失败原因必须直接可见：否则用户只会看到"切片中 0/1"以为还在跑
    rows.push(h('div', { style: 'color:#f87171;white-space:pre-wrap' }, `失败原因：${m.error}`));
  }
  const auditStep = (m.steps || {}).audit || {};
  const audited = auditStep.success_count ?? null;
  const prescreened = auditStep.prescreened_count ?? null;
  if (prescreened > 0 && (audited === 0 || audited === null)) {
    // "ok + 0 条"很容易被读成"没漏洞"，实际是模型一片都没看
    rows.push(h('div', { style: 'color:#fbbf24' },
      `⚠ 本次 0 个切片送模型（${prescreened} 个切片被预筛跳过），结果不代表代码安全，请检查预筛规则或改用确定性基线。`));
  }
  const sources = detail.sources || {};
  if (sources.baseline != null) {
    const base = sources.baseline ?? 0;
    const model = sources.model ?? 0;
    const text = `两条通道：模型 ${model} 条 · 规则 ${base} 条`;
    rows.push(h('div', { style: base > model ? 'color:#fbbf24' : 'color:#9ca3af' },
      base > model
        ? `⚠ ${text}——规则命中更多，请切到「规则」视图并人工核验（模型视图不代表无漏洞）`
        : text));
  }
  const metrics = detail.metrics;
  if (metrics) {
    const calls = metrics.model_calls ?? 0;
    const hits = metrics.cache_hits ?? 0;
    const pt = metrics.prompt_tokens;
    const ct = metrics.completion_tokens;
    const tokenText = (pt == null && ct == null) ? 'tokens —' : `tokens ${pt ?? '—'}+${ct ?? '—'}`;
    rows.push(h('div', { style: 'color:#9ca3af' },
      `模型调用 ${calls} 次 · 缓存命中 ${hits} 次 · ${tokenText} · 预筛跳过 ${metrics.prescreened ?? 0}`));
  }
  renderCompareStrip(detail);
  const retention = detail.source_retention;
  const ttlText = retention
    ? (Number.isInteger(Number(retention.ttl_hours)) ? String(Number(retention.ttl_hours))
                                                     : Number(retention.ttl_hours).toFixed(1))
    : '';
  if (retention) {
    if (retention.expired) {
      rows.push(h('div', { style: 'color:#9ca3af' },
        retention.ttl_hours > 0
          ? `源码已回收（上传目录超过 ${ttlText} 小时已清理），无法点击定位`
          : '源码已回收，无法点击定位'));
    } else if (retention.kind === 'upload' && retention.expires_at) {
      const until = String(retention.expires_at).replace('T', ' ').slice(0, 16);
      rows.push(h('div', { style: 'color:#9ca3af' },
        `源码保留至 ${until}（上传目录 ${ttlText}h 后回收）`));
    } else if (retention.kind === 'local') {
      rows.push(h('div', { style: 'color:#9ca3af' }, '源码为本地目录，不自动清理'));
    }
  }
  $('run-meta').replaceChildren(...rows);
  renderRunChips();
}

/* 摘要 chips：manifest 有基础信息，quality 到了再补耗时/切片细节 */
function renderRunChips() {
  const detail = state.current;
  if (!detail) return;
  const m = detail.manifest || {};
  const ctx = m.audit_context || {};
  const q = (state.quality || {}).quality || {};
  const qm = q.model || {};
  const review = (state.quality || {}).review_totals || {};
  const chunks = q.chunks || {};
  const findings = q.findings || {};
  const stats = detail.stats || {};

  const provider = qm.provider || m.provider || '-';
  const model = qm.name || ctx.model || '-';
  const prompt = qm.prompt || m.prompt || ctx.prompt || '-';
  const evidence = q.evidence_version || (detail.review_meta || {}).evidence_version || '-';

  const chips = [
    ['运行 ID', detail.name],
    ['Provider', provider],
    ['模型', model],
    ['Prompt', prompt],
    ['切片', `${chunks.total ?? stats.total_chunks ?? '-'}（有效 ${chunks.effective ?? '-'}）`],
    ['预筛跳过', chunks.prescreened ?? stats.prescreened_chunks ?? 0],
    ['已隔离', findings.quarantined ?? stats.quarantined_findings_count ?? 0],
    ['照抄示例', findings.example_copy ?? stats.example_copy_findings_count ?? 0],
    ['待核验', review.unique_pending ?? review.pending ?? stats.unique_findings_count ?? 0],
    ['已确认', review.confirmed ?? 0],
    ['误报', review.false_positive ?? 0],
    ['耗时', fmtDuration(q.duration_s)],
    ['证据版本', evidence],
  ];
  $('run-chips').replaceChildren(...chips.map(([k, v]) =>
    h('span', { class: 'chip' }, h('span', { class: 'chip-k' }, k), h('b', {}, v))));
}

function renderStats(stats) {
  const effective = Math.max(0, (stats.successful_chunks || 0) - (stats.prescreened_chunks || 0));
  const cards = [
    ['总切片', stats.total_chunks, ''],
    ['有效审计切片', effective, 'accent'],
    ['预筛跳过', stats.prescreened_chunks, 'warn'],
    ['解析失败', stats.failed_chunks, stats.failed_chunks ? 'bad' : ''],
    ['AI 原始标记', stats.raw_findings_count, ''],
    ['待核验可疑点', stats.unique_findings_count, 'accent'],
    ['已隔离（未定位）', stats.quarantined_findings_count, 'warn'],
    ['照抄示例', stats.example_copy_findings_count, 'warn'],
    ['降级抢救', stats.salvaged_chunks, ''],
  ];
  $('stats-grid').replaceChildren(...cards.map(([label, value, tone]) =>
    h('div', { class: `stat-card${tone ? ' ' + tone : ''}` },
      h('div', { class: 'label' }, label),
      h('div', { class: 'value' }, value ?? '-'))));
  $('stats-grid').setAttribute('aria-busy', 'false');
}

/* ---------- Benchmark ---------- */

function renderBenchmark(b) {
  const box = $('benchmark-body');
  if (!b || !b.available) {
    box.replaceChildren(
      h('div', { class: 'bench-empty' }, '该 run 未运行 benchmark（新建扫描时取消「跳过 benchmark」即可生成）。'),
      h('div', { class: 'notice info benchmark-note' },
        b && b.note ? b.note : '指标来自内置真值集，样本偏小，仅适合看相对趋势。'),
    );
    return;
  }
  const ci = (arr) => (arr && arr.length === 2
    ? `95% CI ${pct(arr[0])} – ${pct(arr[1])}`
    : '95% CI —（该报告未记录）');
  const tiles = [
    ['Recall', b.recall, ci(b.recall_ci)],
    ['Precision', b.precision, ci(b.precision_ci)],
    ['F1', b.f1, '综合调和平均'],
  ];
  const neg = b.negatives || {};
  const meta = [
    ['真值总数', b.ground_truth_count ?? '—'],
    ['漏洞真值', b.vuln_truth_count ?? '—'],
    ['负例', b.negative_truth_count ?? '—'],
    ['TP / FP / FN', `${b.tp ?? '—'} / ${b.fp ?? '—'} / ${b.fn ?? '—'}`],
    ['负例被误报', neg.total == null ? '—' : `${neg.safe_flagged ?? '—'} / ${neg.total}`],
    ['有效审计覆盖', b.coverage_rate == null ? '—'
      : `${b.model_audited_chunks ?? '—'}/${b.total_chunks ?? '—'}（${pct(b.coverage_rate)}）`],
    ['匹配口径', b.match_policy || '—'],
  ];
  const provider = ((state.current && state.current.manifest) || {}).provider || '';
  const isMock = String(provider).toLowerCase() === 'mock'
    || /mock/i.test((state.current && state.current.name) || '');
  const notes = [
    h('div', { class: 'notice info benchmark-note' },
      b.note || '样本偏小，指标更适合看相对趋势。'),
  ];
  if (neg.total) {
    notes.push(h('div', { class: 'notice info benchmark-note' },
      'FP 已包含 silent 负例位置被报到的次数；负例误报同时在下方单列。'));
  }
  if (isMock) {
    notes.push(h('div', { class: 'notice warn benchmark-note' },
      'mock 指标仅用于验证链路，不代表模型能力。'));
  }
  box.replaceChildren(
    h('div', { class: 'bench-grid' }, ...tiles.map(([label, value, sub]) =>
      h('div', { class: 'bench-card' },
        h('div', { class: 'bench-label' }, label),
        h('div', { class: 'bench-value' }, pct(value)),
        h('div', { class: 'bench-ci' }, sub)))),
    h('div', { class: 'bench-meta' }, ...meta.flatMap(([k, v]) => [
      h('span', {}, `${k} `, h('b', {}, v)),
    ])),
    ...notes,
  );
}

/* ---------- 复核统计 ---------- */

async function loadReviewStats() {
  if (!state.current) return;
  const box = $('review-stats');
  try {
    const stats = await api(`/api/runs/${encodeURIComponent(state.current.name)}/review-stats`);
    renderReviewStats(stats);
  } catch (e) {
    box.replaceChildren(h('div', { class: 'notice danger' }, `复核统计加载失败：${e.message}`));
  }
}

function renderReviewStats(stats) {
  const box = $('review-stats');
  const cards = [
    ['确认率', pct(stats.rates.confirm_rate), ''],
    ['误报率', pct(stats.rates.false_positive_rate), ''],
    ['已复核覆盖', pct(stats.rates.coverage), 'accent'],
    ['待复核', stats.totals.pending, 'warn'],
  ];
  const summary = h('div', { class: 'stats-grid' }, ...cards.map(([label, value, tone]) =>
    h('div', { class: `stat-card${tone ? ' ' + tone : ''}` },
      h('div', { class: 'label' }, label),
      h('div', { class: 'value' }, value))));

  const cats = Object.entries(stats.by_category || {})
    .sort((a, b) => (b[1].total || 0) - (a[1].total || 0));
  const catTable = h('table', { class: 'data-table' },
    h('thead', {}, h('tr', {}, ...['类别', '总数', '确认', '误报', '待复核']
      .map((t) => h('th', {}, t)))),
    h('tbody', {}, ...cats.map(([cat, v]) =>
      h('tr', {},
        h('td', {}, cat), h('td', {}, v.total), h('td', {}, v.confirmed),
        h('td', {}, v.false_positive), h('td', {}, v.pending)),
    )),
  );

  const files = Object.entries(stats.by_file || {})
    .sort((a, b) => (b[1].total || 0) - (a[1].total || 0))
    .slice(0, 30);
  const fileTable = h('table', { class: 'data-table' },
    h('thead', {}, h('tr', {}, ...['文件（相对路径）', '总数', '确认', '误报', '待复核']
      .map((t) => h('th', {}, t)))),
    h('tbody', {}, ...files.map(([file, v]) =>
      h('tr', {},
        h('td', { class: 'mono' }, file), h('td', {}, v.total), h('td', {}, v.confirmed),
        h('td', {}, v.false_positive), h('td', {}, v.pending)),
    )),
  );

  box.replaceChildren(
    h('div', {}, h('h3', { class: 'section-title' }, '复核概览'), summary),
    h('div', {},
      h('h3', { class: 'section-title' }, '按类别'),
      cats.length ? h('div', { class: 'table-scroll' }, catTable)
        : h('div', { class: 'table-empty' }, '暂无可分类数据')),
    h('div', {},
      h('h3', { class: 'section-title' }, '按文件'),
      files.length ? h('div', { class: 'table-scroll' }, fileTable)
        : h('div', { class: 'table-empty' }, '暂无数据')),
  );
}

/* ---------- 可疑点清单 ---------- */

function buildCategoryFilter(stats) {
  const sel = $('f-category');
  const current = sel.value;
  sel.replaceChildren(h('option', { value: '' }, '全部类别'));
  for (const cat of Object.keys(stats.categories || {})) {
    sel.append(h('option', { value: cat }, `${cat} (${stats.categories[cat]})`));
  }
  sel.value = current;
}

function currentFilters() {
  const params = new URLSearchParams();
  const mapping = {
    'f-risk': 'risk', 'f-category': 'category', 'f-cwe': 'cwe',
    'f-file': 'file', 'f-confidence': 'confidence', 'f-verdict': 'verdict',
  };
  for (const [id, key] of Object.entries(mapping)) {
    const v = $(id).value.trim();
    if (v) params.set(key, v);
  }
  const group = $('f-group').value;
  if (group && group !== 'all') params.set('group', group);
  params.set('sort', $('f-sort').value || 'priority');
  return params;
}

function hasActiveFilters() {
  return ['f-risk', 'f-category', 'f-cwe', 'f-file', 'f-confidence', 'f-verdict', 'f-q']
    .some((id) => $(id).value.trim())
    || $('f-group').value !== 'unique';
}

async function loadFindings(showSkeleton = false) {
  if (!state.current) return;
  if (showSkeleton) renderFindingsSkeleton();
  const params = currentFilters();
  try {
    const data = await api(`/api/runs/${encodeURIComponent(state.current.name)}/findings?${params}&source=${state.source || 'model'}`);
    let items = data.items || [];
    // 关键词在本地过滤（不新增 API 参数）：命中 ID/类别/CWE/文件/理由/snippet
    const keyword = $('f-q').value.trim().toLowerCase();
    if (keyword) {
      items = items.filter((it) => [
        it.id, it.category, it.cwe, it.file, it.reason, it.snippet,
        ...(it.also_categories || []),
      ].join(' ').toLowerCase().includes(keyword));
    }
    state.findings = items;
    if (state.selected && !items.some((it) => it.id === state.selected.id)) {
      state.selected = null;
      resetDetail();
    }
    renderFindings({ total: items.length });
  } catch (e) {
    state.findings = [];
    renderFindingsError(e.message);
  }
}

async function loadExperiments() {
  const box = $('experiments-body');
  if (!box) return;
  try {
    const data = await api('/api/experiments');
    box.replaceChildren(...(data.cards || []).map((c) => h('div', { class: 'stat-card' },
      h('div', { class: 'stat-label' }, c.title),
      h('div', { class: 'stat-value', style: 'font-size:18px' }, c.conclusion),
      h('div', { class: 'muted', style: 'font-size:12px;margin-top:6px' },
        `${c.sample} · 复跑：${c.rerun}`),
    )));
    box.setAttribute('aria-busy', 'false');
  } catch (e) {
    box.replaceChildren(h('div', { class: 'muted' }, `实验数据加载失败：${e.message}`));
  }
}

function renderFindingsSkeleton() {
  const body = $('findings-body');
  body.replaceChildren(...Array.from({ length: 6 }, () =>
    h('tr', { 'aria-hidden': 'true' }, h('td', { colspan: 8 },
      h('div', { class: 'stat-skeleton' })))));
  $('findings-empty').classList.add('hidden');
  $('findings-count').textContent = '加载中…';
}

function renderFindingsError(message) {
  $('findings-body').replaceChildren();
  $('findings-count').textContent = '加载失败';
  $('findings-empty').classList.remove('hidden');
  $('findings-empty').replaceChildren(
    h('b', {}, '清单加载失败'),
    h('span', {}, message || '请稍后重试'),
  );
}

function renderFindings(data) {
  const group = $('f-group').value;
  const suffix = group === 'quarantine' ? '（已隔离，不计入结论）' : '';
  $('findings-count').textContent = `共 ${data.total} 条待核验可疑点${suffix}`;
  const body = $('findings-body');
  body.replaceChildren();

  for (const item of state.findings) {
    const selected = state.selected && state.selected.id === item.id;
    const row = h('tr', {
      class: selected ? 'selected' : '',
      tabindex: '0',
      'data-fid': item.id,
      'aria-selected': selected ? 'true' : 'false',
      onclick: () => showDetail(item),
      onkeydown: (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          showDetail(item);
        }
      },
    },
      h('td', {}, h('span', { class: `badge priority ${priorityClass(item.priority)}` }, item.priority || 'P3')),
      h('td', {}, riskBadge(item.risk),
        h('span', { class: 'cell-conf' }, item.confidence || '—')),
      h('td', {}, item.category || '-'),
      h('td', { class: 'cell-file' }, safePath(item.file),
        h('span', { class: 'line' }, ` : ${item.line ?? '-'}`)),
      h('td', { class: 'cell-cwe' }, item.cwe || '未标注'),
      h('td', { class: 'cell-verdict' }, verifyBadge(item.snippet_verification)),
      h('td', { class: 'cell-verdict' },
        item.group === 'unique' ? statusBadge(item) : h('span', { class: 'muted' }, '—')),
      h('td', { class: 'muted' }, item.group === 'unique'
        ? ((state.current.manifest || {}).provider || '-')
        : GROUP_TEXT[item.group] || '-'),
    );
    body.append(row);
  }

  const empty = $('findings-empty');
  if (!state.findings.length) {
    empty.classList.remove('hidden');
    empty.replaceChildren(
      h('b', {}, hasActiveFilters() ? '没有符合条件的结果' : '暂无待核验可疑点'),
      h('span', {}, hasActiveFilters() ? '试试清除部分筛选条件。' : 'AI 未在该 run 中标记可疑点。'),
    );
  } else {
    empty.classList.add('hidden');
  }
}

/* ---------- 覆盖与隔离 ---------- */

function renderCoverageSkeleton() {
  $('coverage-summary').replaceChildren(h('div', { class: 'stat-skeleton' }));
  $('skipped-table').replaceChildren(h('div', { class: 'stat-skeleton' }));
  $('failed-table').replaceChildren(h('div', { class: 'stat-skeleton' }));
}

async function loadQuality() {
  if (!state.current) return;
  try {
    const data = await api(`/api/runs/${encodeURIComponent(state.current.name)}/quality`);
    state.quality = data;
    renderCoverage(data);
    renderQuarantine(data);
    renderRunChips();
  } catch (e) {
    const notice = h('div', { class: 'notice danger' }, `质量摘要加载失败：${e.message}`);
    $('coverage-summary').replaceChildren(notice);
    $('skipped-table').replaceChildren();
    $('failed-table').replaceChildren();
    $('quarantine-table').replaceChildren();
  }
}

function renderCoverage(data) {
  const q = data.quality || {};
  const chunks = q.chunks || {};
  const review = q.review || data.review_totals || {};
  const model = q.model || {};
  const cards = [
    ['有效审计切片', `${chunks.effective ?? '-'} / ${chunks.total ?? '-'}`],
    ['预筛跳过', chunks.prescreened ?? 0],
    ['解析失败', chunks.failed ?? 0],
    ['待复核', review.pending ?? 0],
  ];
  $('coverage-summary').replaceChildren(
    h('div', { class: 'stats-grid' }, ...cards.map(([label, value]) =>
      h('div', { class: 'stat-card' },
        h('div', { class: 'label' }, label),
        h('div', { class: 'value' }, value)))),
    h('div', { class: 'kv', style: 'margin-top:16px' },
      h('span', { class: 'k' }, '证据版本'), h('span', { class: 'v mono' }, q.evidence_version || '-'),
      h('span', { class: 'k' }, '模型'), h('span', { class: 'v' }, `${model.name || '-'} · ${model.provider || '-'}`),
      h('span', { class: 'k' }, 'Prompt'), h('span', { class: 'v' }, `${model.prompt || '-'} · ${(model.prompt_sha256 || '').slice(0, 8) || '-'}`),
      h('span', { class: 'k' }, '运行'), h('span', { class: 'v' }, q.run_id || '-'),
    ),
  );
  renderChunkTable('skipped-table', data.skipped, '未发现安全 sink，未送模型');
  renderChunkTable('failed-table', data.failed, '解析失败');
}

function renderChunkTable(id, rows, fallbackReason) {
  const box = $(id);
  rows = rows || [];
  if (!rows.length) {
    box.replaceChildren(h('div', { class: 'table-empty' }, '（无）'));
    return;
  }
  const table = h('table', { class: 'data-table' },
    h('thead', {}, h('tr', {}, ...['文件', '切片行范围', '原因'].map((t) => h('th', {}, t)))),
    h('tbody', {}, ...rows.map((r) => h('tr', {},
      h('td', { class: 'mono' }, safePath(r.file) || '-'),
      h('td', {}, `${r.line_start}-${r.line_end}`),
      h('td', {}, r.error || r.reason || fallbackReason)))),
  );
  box.replaceChildren(h('div', { class: 'table-scroll' }, table));
}

function renderQuarantine(data) {
  const rows = data.quarantined || [];
  const located = rows.filter((r) => r.group !== 'example_copy').length;
  $('quarantine-summary').replaceChildren(
    h('span', {}, `共 ${rows.length} 条：snippet 未定位 ${located} · 照抄示例 ${rows.length - located}`));
  const box = $('quarantine-table');
  if (!rows.length) {
    box.replaceChildren(h('div', { class: 'table-empty' }, '（无隔离内容）'));
    return;
  }
  const table = h('table', { class: 'data-table' },
    h('thead', {}, h('tr', {}, ...['ID', '文件 : 行', '类别', '校验结果', '隔离原因', 'snippet 摘要']
      .map((t) => h('th', {}, t)))),
    h('tbody', {}, ...rows.map((r) => h('tr', {},
      h('td', { class: 'mono' }, r.id || '-'),
      h('td', {}, `${safePath(r.file)} : ${r.line ?? '-'}`),
      h('td', {}, r.category || '-'),
      h('td', {}, verifyBadge(r.verification)),
      h('td', {}, r.reason || '-'),
      h('td', { class: 'mono' }, r.snippet || '')))),
  );
  box.replaceChildren(h('div', { class: 'table-scroll' }, table));
}

/* ---------- 详情 / 证据链 ---------- */

function resetDetail() {
  const box = $('finding-detail');
  box.className = 'finding-detail empty';
  box.replaceChildren('点击左侧任意一条查看证据链；AI 标记仅为待核验可疑点。');
}

function provenance() {
  const m = (state.current || {}).manifest || {};
  const ctx = m.audit_context || {};
  return {
    provider: m.provider || ctx.provider || '-',
    model: ctx.model || '-',
    prompt: m.prompt || ctx.prompt || '-',
    modelDigest: ctx.model_digest || '',
    promptSha: ctx.prompt_sha256 || '',
    temperature: ctx.temperature,
  };
}

function evidenceVersion() {
  const q = (state.quality || {}).quality || {};
  return q.evidence_version || (state.current.review_meta || {}).evidence_version || '-';
}

function showDetail(item) {
  state.selected = item;
  // 只切换行选中态，不重建表格（保留滚动位置与键盘焦点）
  for (const row of document.querySelectorAll('#findings-body tr')) {
    const on = row.dataset.fid === item.id;
    row.classList.toggle('selected', on);
    row.setAttribute('aria-selected', on ? 'true' : 'false');
  }

  const box = $('finding-detail');
  box.className = 'finding-detail';
  box.replaceChildren();

  const review = item.review || {};
  const provider = provenance();
  const group = item.group || 'unique';
  const isUnique = group === 'unique';

  box.append(
    h('div', { class: 'detail-head' },
      h('div', {},
        h('h3', {}, `${item.priority || 'P3'} · ${item.category || '未知类别'}（待核验）`),
        h('div', { class: 'detail-badges' },
          riskBadge(item.risk),
          h('span', { class: 'badge priority ' + priorityClass(item.priority) }, item.priority || 'P3'),
          h('span', { class: 'badge verify-na' }, `置信度 ${item.confidence || '—'}`),
          statusBadge(item),
          !isUnique ? h('span', { class: 'badge quarantined' }, GROUP_TEXT[group] || group) : null)),
      h('div', {}, '')),
  );

  if (!isUnique) {
    box.append(h('div', { class: 'notice warn', style: 'margin-top:12px' },
      '该条属于隔离内容：snippet 未在源码中定位或照抄 Prompt 示例，不是可疑点，不得计入审计结论。'));
  }

  /* ① 标识与定位 */
  box.append(
    h('div', { class: 'evidence-step' },
      h('div', { class: 'step-title' }, '① 标识与定位'),
      h('div', { class: 'kv' },
        h('span', { class: 'k' }, 'Finding ID'), h('span', { class: 'v mono' }, item.id || '-'),
        h('span', { class: 'k' }, '证据版本'), h('span', { class: 'v mono' }, evidenceVersion()),
        h('span', { class: 'k' }, '文件'), h('span', { class: 'v mono' }, safePath(item.file)),
        h('span', { class: 'k' }, '绝对行号'), h('span', { class: 'v' }, item.line ?? '-'),
        h('span', { class: 'k' }, '切片范围'), h('span', { class: 'v' }, `${item.chunk?.line_start ?? '?'} - ${item.chunk?.line_end ?? '?'}`),
        h('span', { class: 'k' }, 'CWE'), h('span', { class: 'v' }, item.cwe || '未标注'),
        h('span', { class: 'k' }, '分组'), h('span', { class: 'v' }, GROUP_TEXT[group] || group),
      )),
  );

  /* ② 代码证据 */
  const snippetBox = h('pre', { class: 'snippet' }, item.snippet || '（无代码片段）');
  box.append(
    h('div', { class: 'evidence-step' },
      h('div', { class: 'step-title' }, '② 代码证据与校验'),
      snippetBox,
      h('div', { class: 'kv', style: 'margin-top:8px' },
        h('span', { class: 'k' }, '校验结果'),
        h('span', { class: 'v' }, verifyBadge(item.snippet_verification || (item.verified ? 'exact' : '未记录'))),
      )),
  );

  /* ③ 模型判断与溯源 */
  box.append(
    h('div', { class: 'evidence-step' },
      h('div', { class: 'step-title' }, '③ 模型判断与溯源'),
      h('div', { class: 'kv' },
        h('span', { class: 'k' }, '模型理由'), h('span', { class: 'v' }, item.reason || '-'),
        h('span', { class: 'k' }, 'Provider'), h('span', { class: 'v' }, provider.provider),
        h('span', { class: 'k' }, '模型'), h('span', { class: 'v' }, `${provider.model}${provider.modelDigest ? ' @' + provider.modelDigest.slice(0, 8) : ''}`),
        h('span', { class: 'k' }, 'Prompt'), h('span', { class: 'v' }, `${provider.prompt}${provider.promptSha ? ' @' + provider.promptSha.slice(0, 8) : ''}`),
        h('span', { class: 'k' }, '证据版本'), h('span', { class: 'v mono' }, evidenceVersion()),
      )),
  );

  /* ④ 源码定位 */
  const hasSource = !!(state.current.manifest || {}).target && item.file;
  box.append(
    h('div', { class: 'evidence-step' },
      h('div', { class: 'step-title' }, '④ 源码定位'),
      h('div', { class: 'detail-actions' },
        h('button', {
          class: 'btn', type: 'button',
          ...(hasSource ? { onclick: () => loadSource(item) } : { disabled: true, title: '该 run 缺少源码目录' }),
        }, '在源码中定位'),
        h('span', { class: 'muted', style: 'font-size:11px;align-self:center' },
          hasSource ? '目标行会高亮并滚动到视野内' : '该 run 缺少源码目录')),
      h('div', { id: 'source-panel', class: 'source-panel' }),
    ),
  );

  /* ⑤ 人工处置 */
  if (isUnique) box.append(buildReviewSection(item, review));

  // 窄屏详情位于表格下方，选中后滚入视野
  if (window.matchMedia('(max-width: 1100px)').matches) {
    box.scrollIntoView({ block: 'nearest' });
  }
}

function buildReviewSection(item, review) {
  const current = review.status || 'unreviewed';
  let pending = current;
  let reasonValue = review.reason_tag || '';

  const seg = h('div', { class: 'status-seg', role: 'group', 'aria-label': '复核状态' });
  const buttons = {};
  const allowed = ALLOWED_TRANSITIONS[current] || [];
  for (const status of STATUS_ORDER) {
    const blocked = status !== current && !allowed.includes(status);
    const btn = h('button', {
      type: 'button',
      'aria-pressed': status === current ? 'true' : 'false',
      disabled: blocked,
      title: blocked ? '当前状态不允许该操作' : null,
      onclick: () => {
        pending = status;
        for (const [s, b] of Object.entries(buttons)) {
          b.setAttribute('aria-pressed', s === status ? 'true' : 'false');
        }
        syncReason();
        saveBtn.disabled = status === current;
      },
    }, STATUS_TEXT[status]);
    buttons[status] = btn;
    seg.append(btn);
  }

  const reasonSel = h('select', {});
  reasonSel.append(h('option', { value: '' }, '请选择原因'));
  for (const [value, label] of Object.entries(REASON_TEXT)) {
    reasonSel.append(h('option', { value }, label));
  }
  reasonSel.value = reasonValue;
  reasonSel.addEventListener('change', () => { reasonValue = reasonSel.value; });

  const reviewer = h('input', {
    placeholder: '复核人（本地记住）',
    value: localStorage.getItem('auditor') || '',
  });
  const note = h('textarea', { class: 'review-note', rows: 3, placeholder: '复核备注（可选）' });
  note.value = review.note || '';

  const reasonLabel = h('label', { class: 'wide' }, '误报 / 需补上下文原因', reasonSel);
  const syncReason = () => {
    const need = pending === 'false_positive' || pending === 'need_context';
    reasonLabel.classList.toggle('hidden', !need);
  };
  syncReason();

  const saveBtn = h('button', {
    class: 'btn primary', type: 'button',
    disabled: true,
    onclick: () => saveReview(item, pending, note.value, reasonValue, reviewer.value),
  }, '保存处置');

  const history = (review.history || []).slice(-4).reverse();

  return h('div', { class: 'evidence-step' },
    h('div', { class: 'step-title' }, '⑤ 人工处置'),
    seg,
    h('div', { class: 'review-fields' },
      reasonLabel,
      h('label', {}, '复核人', reviewer),
      h('label', { class: 'wide' }, '备注', note),
    ),
    h('div', { class: 'detail-actions' },
      saveBtn,
      h('span', { class: 'review-hint' },
        `当前：${STATUS_TEXT[current]}${review.stale ? '（证据已更新，建议复核）' : ''}${review.updated_at ? ' · ' + review.updated_at : ''}`),
    ),
    history.length ? h('div', { class: 'review-history' },
      h('div', { class: 'k' }, '最近记录'),
      ...history.map((ev) => h('div', {},
        `${STATUS_TEXT[ev.from || 'unreviewed']} → ${STATUS_TEXT[ev.to] || ev.to}`
        + `${ev.reviewer ? ' · ' + ev.reviewer : ''} · ${ev.at || ''}${ev.note ? ' · ' + ev.note : ''}`))) : null,
  );
}

async function saveReview(item, status, noteText, reasonTag, reviewer) {
  if (status === 'false_positive' || status === 'need_context') {
    if (!reasonTag) { toast('请先选择误报 / 需补上下文的原因'); return; }
  }
  if (reviewer) localStorage.setItem('auditor', reviewer);
  const box = $('finding-detail');
  const btn = box.querySelector('.detail-actions .primary');
  const prev = item.review || {};
  const prevStatus = prev.status || 'unreviewed';
  try {
    box.classList.add('detail-saving');
    if (btn) { btn.disabled = true; btn.textContent = '保存中…'; }
    const data = await api(`/api/runs/${encodeURIComponent(state.current.name)}/reviews/${item.id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        status,
        reason_tag: status === 'false_positive' || status === 'need_context' ? reasonTag : null,
        reviewer: reviewer || '',
        note: noteText || '',
        expected_revision: (state.current.review_meta || {}).revision ?? null,
      }),
    });
    if (state.current.review_meta) state.current.review_meta.revision = data.revision;
    toast(`已保存：${STATUS_TEXT[status] || status}`, prevStatus !== status ? {
      label: '撤销',
      onClick: () => undoReview(item.id, prevStatus, prev.reason_tag || ''),
    } : null);
    await refreshAfterReview(item.id);
  } catch (e) {
    box.classList.remove('detail-saving');
    if (btn) { btn.disabled = false; btn.textContent = '保存处置'; }
    if (String(e.message).includes('已被他人更新')) {
      const banner = h('div', { class: 'conflict-banner', role: 'alert' },
        h('b', {}, '复核记录已被更新：'),
        '你编辑期间有人修改了这条复核。你的输入仍保留，请刷新后重试。',
        h('button', {
          type: 'button', class: 'btn ghost', style: 'margin-left:8px',
          onclick: () => refreshAfterReview(item.id),
        }, '加载最新记录'));
      box.querySelector('.conflict-banner')?.remove();
      box.prepend(banner);
      toast('复核记录已被他人更新（revision 冲突）');
    } else {
      toast(`保存失败：${e.message}`);
    }
  }
}

async function undoReview(findingId, prevStatus, prevReason) {
  if (!state.current) return;
  try {
    await api(`/api/runs/${encodeURIComponent(state.current.name)}/reviews/${findingId}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        status: prevStatus,
        reason_tag: prevReason || null,
        reviewer: localStorage.getItem('auditor') || '',
        note: '撤销上一步处置',
        expected_revision: (state.current.review_meta || {}).revision ?? null,
      }),
    });
    toast('已撤销上一步处置');
    await refreshAfterReview(findingId);
  } catch (e) {
    toast(`撤销失败：${e.message}`);
  }
}

async function refreshAfterReview(findingId) {
  await loadFindings(false);
  await loadQuality();
  await loadReviewStats();
  const updated = state.findings.find((f) => f.id === findingId);
  if (updated) showDetail(updated);
}

/* ---------- 源码面板 ---------- */

async function loadSource(item) {
  const panel = $('source-panel');
  if (!panel) return;
  panel.replaceChildren(h('div', { class: 'source-loading' }, '加载源码中…'));
  try {
    const params = new URLSearchParams({ path: item.file, line: item.line || 1, context: 20 });
    const data = await api(`/api/runs/${encodeURIComponent(state.current.name)}/source?${params}`);
    const code = h('div', { class: 'source-code' });
    for (const ln of data.lines) {
      code.append(h('div', { class: `source-line${ln.n === data.focus_line ? ' focus' : ''}` },
        h('span', { class: 'n' }, ln.n), h('span', { class: 't' }, ln.text)));
    }
    panel.replaceChildren(
      h('div', { class: 'source-title' },
        `${safePath(data.rel_path || data.path)}（第 ${data.focus_line} 行高亮，共 ${data.total_lines} 行）`),
      code);
    const focus = code.querySelector('.source-line.focus');
    if (focus) {
      code.scrollTop = Math.max(0, focus.offsetTop - code.clientHeight / 2 + focus.clientHeight / 2);
    }
  } catch (e) {
    panel.replaceChildren(h('div', { class: 'source-loading' }, `源码读取失败：${e.message}`));
  }
}

/* ---------- 扫描任务 ---------- */

function renderJob(job) {
  state.job = job;
  const panel = $('job-panel');
  const newBtn = $('btn-new-scan');
  if (!job) {
    panel.classList.add('hidden');
    $('active-scan').classList.add('hidden');
    newBtn.disabled = false;
    return;
  }
  panel.classList.remove('hidden');
  const running = job.status === 'running';
  $('job-title').textContent = job.run_name || '扫描任务';
  $('job-stage').textContent = STAGE_TEXT[job.stage] || job.stage || '-';
  $('job-progress-text').textContent =
    `${job.done}/${job.total} 切片（${job.percent ?? 0}%）· 成功 ${job.success ?? 0} · 失败 ${job.failed ?? 0} · ${job.status}`;
  $('job-progress-bar').style.width = `${job.percent || 0}%`;
  $('job-progress').setAttribute('aria-valuenow', String(job.percent || 0));
  $('btn-stop-scan').classList.toggle('hidden', !running);
  $('active-scan').classList.remove('hidden');
  $('active-scan').textContent = running ? `扫描中：${job.run_name || ''}` : `最近任务：${job.status}`;
  newBtn.disabled = running;

  const order = ['slice', 'audit', 'export'];
  const currentIdx = order.indexOf(job.stage);
  for (const el of document.querySelectorAll('#job-stages span')) {
    const idx = order.indexOf(el.dataset.stage);
    el.classList.toggle('done', job.stage === 'done' || (currentIdx >= 0 && idx < currentIdx));
    el.classList.toggle('active', running && idx === currentIdx);
  }
}

function startPolling(jobId) {
  clearInterval(state.pollTimer);
  state.pollTimer = setInterval(async () => {
    try {
      const job = await api(`/api/scans/${jobId}`);
      renderJob(job);
      if (job.status !== 'running') {
        clearInterval(state.pollTimer);
        const suffix = job.error ? `：${String(job.error).slice(0, 160)}` : '';
        toast(`扫描 ${job.run_name || ''} 结束：${job.status}${suffix}`);
        await loadRuns();
        // 失败也要选中该 run：否则详情页停在"unknown / 切片中"，看不到失败原因
        if (job.run_name) selectRun(job.run_name);
      }
    } catch (e) {
      clearInterval(state.pollTimer);
      toast(`进度查询失败：${e.message}`);
      $('btn-new-scan').disabled = false;
    }
  }, 2000);
}

async function resumeJobs() {
  try {
    const data = await api('/api/scans');
    const jobs = data.jobs || [];
    const active = jobs.find((j) => j.status === 'running') || jobs[jobs.length - 1];
    if (active) {
      renderJob(active);
      if (active.status === 'running') startPolling(active.job_id);
    }
  } catch { /* 首次启动无任务 */ }
}

function openScanDialog() {
  if (state.job && state.job.status === 'running') {
    toast('已有扫描进行中，请等待完成或先停止');
    return;
  }
  const o = state.options || {};
  $('scan-target').value = o.default_target || '';
  $('scan-upload-id').value = '';
  $('drop-status').classList.add('hidden');
  $('drop-status').classList.remove('error');
  $('drop-status').textContent = '';
  const promptSel = $('scan-prompt');
  promptSel.replaceChildren();
  for (const p of o.prompts || []) {
    promptSel.append(h('option', { value: p, ...(p === o.default_prompt ? { selected: 'selected' } : {}) }, p));
  }
  const provSel = $('scan-provider');
  provSel.replaceChildren();
  for (const p of o.providers || []) {
    provSel.append(h('option', {
      value: p, ...(p === o.default_provider ? { selected: 'selected' } : {}),
    }, PROVIDER_LABEL[p] || p));
  }
  syncProviderNote();
  $('scan-dialog').showModal();
}

function syncProviderNote() {
  const provider = $('scan-provider').value;
  $('provider-note').textContent = PROVIDER_HINT[provider] || '';
}

async function uploadFiles(files) {
  const fd = new FormData();
  for (const f of files) fd.append('files', f);
  const resp = await fetch('/api/upload', { method: 'POST', body: fd });
  if (!resp.ok) {
    let msg = `上传失败 (HTTP ${resp.status})`;
    try {
      const detail = (await resp.json()).detail;
      if (typeof detail === 'string') msg = detail;
    } catch { /* 忽略 */ }
    throw new Error(msg);
  }
  return resp.json();
}

function showDropStatus(msg, isError = false) {
  const el = $('drop-status');
  el.textContent = msg;
  el.classList.toggle('error', !!isError);
  el.classList.remove('hidden');
}

function bindDropZone() {
  const zone = $('drop-zone');
  const fileInput = $('dz-file-input');
  $('dz-browse').addEventListener('click', (e) => { e.preventDefault(); fileInput.click(); });
  zone.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', (e) => handleFiles(e.target.files));
  zone.addEventListener('dragenter', (e) => { e.preventDefault(); zone.classList.add('drag-over'); });
  zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('drag-over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('drag-over'));
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('drag-over');
    if (e.dataTransfer.files.length) handleFiles(e.dataTransfer.files);
  });

  async function handleFiles(fileList) {
    const files = Array.from(fileList);
    if (!files.length) return;
    if (files.length > 30) { showDropStatus('单次最多 30 个文件', true); return; }
    showDropStatus(`正在上传 ${files.length} 个文件…`);
    try {
      const data = await uploadFiles(files);
      $('scan-target').value = data.target;
      $('scan-upload-id').value = data.upload_id;
      const totalKB = (data.total_bytes / 1024).toFixed(1);
      showDropStatus(`已上传 ${data.files.length} 个文件（${totalKB} KB），扫描完成后自动清理`);
    } catch (err) {
      showDropStatus(`上传失败：${err.message}`, true);
    }
  }
}

/* ---------- Tab ---------- */

function initTabs() {
  const tabs = Array.from(document.querySelectorAll('.tab'));
  const activate = (tab) => {
    for (const t of tabs) {
      const on = t === tab;
      t.classList.toggle('active', on);
      t.setAttribute('aria-selected', on ? 'true' : 'false');
      t.setAttribute('tabindex', on ? '0' : '-1');
    }
    for (const pane of document.querySelectorAll('.tab-pane')) {
      pane.classList.toggle('hidden', pane.id !== `tab-${tab.dataset.tab}`);
    }
  };
  tabs.forEach((tab, idx) => {
    tab.addEventListener('click', () => activate(tab));
    tab.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
      e.preventDefault();
      const next = tabs[(idx + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length];
      next.focus();
      activate(next);
    });
  });
}

/* ---------- 事件绑定 ---------- */

function initFilters() {
  $('btn-filter')?.addEventListener('click', () => loadFindings());
  for (const id of ['f-group', 'f-risk', 'f-category', 'f-confidence', 'f-verdict', 'f-sort']) {
    $(id).addEventListener('change', () => loadFindings(true));
  }
  for (const id of ['f-file', 'f-cwe', 'f-q']) {
    $(id).addEventListener('input', () => {
      clearTimeout(state.filterTimer);
      state.filterTimer = setTimeout(() => loadFindings(false), 280);
    });
  }
  $('btn-clear-filter').addEventListener('click', () => {
    for (const id of ['f-risk', 'f-category', 'f-cwe', 'f-file', 'f-confidence', 'f-verdict', 'f-q']) {
      $(id).value = '';
    }
    $('f-group').value = 'unique';
    $('f-sort').value = 'priority';
    loadFindings(true);
  });
}

function initKeyboard() {
  // 快捷键只在详情面板内生效，避免在筛选/搜索时误触
  document.addEventListener('keydown', (ev) => {
    const detail = $('finding-detail');
    if (!state.selected || !state.current || !detail) return;
    if (!detail.contains(ev.target)) return;
    if (ev.target.closest('input, textarea, select')) return;
    const key = (ev.key || '').toLowerCase();
    if (!['c', 'f', 'n'].includes(key)) return;
    ev.preventDefault();
    if (key === 'n') {
      advanceToPending(state.selected.id);
      return;
    }
    const status = key === 'c' ? 'confirmed' : 'false_positive';
    let reason = '';
    if (key === 'f') {
      const sel = detail.querySelector('.review-fields select');
      reason = (sel && sel.value) || 'other';
    }
    const reviewer = detail.querySelector('.review-fields input');
    const note = detail.querySelector('.review-note');
    saveReview(state.selected, status, note ? note.value : '', reason,
      reviewer ? reviewer.value : '');
  });
}

function advanceToPending(afterId) {
  const index = state.findings.findIndex((f) => f.id === afterId);
  if (index < 0) return;
  const rotated = state.findings.slice(index + 1).concat(state.findings.slice(0, index + 1));
  const next = rotated.find((f) => {
    const status = f.review && f.review.status;
    return !status || status === 'unreviewed' || status === 'need_context';
  });
  if (next) showDetail(next);
  else toast('没有待复核项了');
}

document.addEventListener('DOMContentLoaded', async () => {
  document.getElementById('tabbtn-experiments')?.addEventListener('click', loadExperiments);
  // 长驻标签页：服务端前端构建变化时提示刷新，避免继续用旧逻辑看新数据
  try {
    const v = await api('/api/ui-version');
    const loadedBuild = v.build;
    setInterval(async () => {
      try {
        const now = await api('/api/ui-version');
        if (now.build !== loadedBuild && !state.uiOutdated) {
          state.uiOutdated = true;
          toast('界面代码已更新，请按 Ctrl+Shift+R 刷新后查看最新功能');
        }
      } catch { /* 轮询失败忽略 */ }
    }, 60000);
  } catch { /* 旧后端无此接口时忽略 */ }

  initTheme();
  initSidebar();
  initTabs();
  initFilters();
  initKeyboard();

  $('btn-export-report').addEventListener('click', exportReport);
  $('btn-new-scan').addEventListener('click', openScanDialog);
  $('btn-empty-scan').addEventListener('click', openScanDialog);
  $('btn-cancel-scan').addEventListener('click', () => $('scan-dialog').close());
  $('scan-provider').addEventListener('change', syncProviderNote);
  bindDropZone();

  $('scan-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const startBtn = $('btn-start-scan');
    startBtn.disabled = true;
    startBtn.textContent = '启动中…';
    try {
      const body = {
        target: $('scan-target').value,
        prompt: $('scan-prompt').value,
        provider: $('scan-provider').value,
        skip_benchmark: $('scan-skip-benchmark').checked,
      };
      const uploadId = $('scan-upload-id').value;
      if (uploadId) body.upload_id = uploadId;
      const data = await api('/api/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      $('scan-dialog').close();
      toast(`扫描已启动：${data.run_name}`);
      await loadRuns();
      startPolling(data.job_id);
    } catch (err) {
      toast(`启动失败：${err.message}`);
    } finally {
      startBtn.disabled = false;
      startBtn.textContent = '开始扫描';
    }
  });

  $('btn-stop-scan').addEventListener('click', async () => {
    if (!state.job) return;
    try {
      await api(`/api/scans/${state.job.job_id}/stop`, { method: 'POST' });
      toast('已发送停止指令（已完成切片会保留，可断点续跑）');
    } catch (e) {
      toast(`停止失败：${e.message}`);
    }
  });

  try {
    state.options = await api('/api/options');
  } catch (e) {
    toast(`配置加载失败：${e.message}`);
  }
  await loadRuns(false);
  await resumeJobs();
});

/* ---------- 报告导出 ---------- */

async function exportReport() {
  if (!state.current) return;
  const btn = $('btn-export-report');
  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = '导出中…';
  try {
    const data = await api(
      `/api/runs/${encodeURIComponent(state.current.name)}/export-report`,
      { method: 'POST' },
    );
    toast(`已导出 ${data.report}（${data.unique_findings} 条可疑点）`);
    await selectRun(state.current.name);
  } catch (e) {
    toast(`导出失败：${e.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = original;
  }
}