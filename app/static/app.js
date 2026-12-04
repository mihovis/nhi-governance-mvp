/* NHI Governance Platform MVP — Frontend Controller */

let allNHI = [];
let statsData = null;
let chartSources = null;
let chartRisks = null;
let cyInstance = null;

const RISK_BADGE = {
  Critical: 'bg-red-500/15 text-red-400 border border-red-500/30',
  High: 'bg-orange-500/15 text-orange-400 border border-orange-500/30',
  Medium: 'bg-amber-500/15 text-amber-300 border border-amber-500/30',
  Low: 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30',
};

const TAB_TITLES = {
  dashboard: 'Executive Summary для CISO',
  inventory: 'Единый реестр нечеловеческих идентичностей (NHI)',
  graph: 'Визуальный граф связей и Blast Radius',
  scanner: 'Экспресс-аудит конфигураций (Read-Only)',
  compliance: 'Комплаенс ФСТЭК № 117 / ГОСТ Р 57580.1 и Журнал аудита',
};

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  setTimeout(() => el.classList.add('hidden'), 3500);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function switchTab(tabName) {
  document.querySelectorAll('.tab-panel').forEach((p) => p.classList.add('hidden'));
  document.getElementById(`tab-${tabName}`).classList.remove('hidden');

  document.querySelectorAll('.nav-item').forEach((b) => b.classList.remove('active'));
  document.querySelector(`.nav-item[data-tab="${tabName}"]`)?.classList.add('active');

  document.getElementById('page-title').textContent = TAB_TITLES[tabName] || 'NHI Governance';

  if (tabName === 'graph') {
    renderDependencyGraph();
  } else if (tabName === 'compliance') {
    loadAuditLog();
  }
}

document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

async function refreshAll() {
  await Promise.all([loadStats(), loadInventory(), loadAuditLog()]);
  if (!document.getElementById('tab-graph').classList.contains('hidden')) {
    renderDependencyGraph();
  }
}

async function loadStats() {
  const res = await fetch('/api/stats');
  statsData = await res.json();

  document.getElementById('kpi-total').textContent = statsData.total_nhi;
  document.getElementById('kpi-overperm').textContent = statsData.over_permissioned_count;
  document.getElementById('kpi-overperm-pct').textContent = `${statsData.over_permissioned_pct}%`;
  document.getElementById('kpi-eternal').textContent = statsData.eternal_secrets_count;
  document.getElementById('kpi-orphan').textContent = statsData.orphan_keys_count;
  document.getElementById('avg-risk-pill').textContent = `Средний риск: ${statsData.average_risk_score}/100`;

  renderCharts(statsData);
}

function renderCharts(stats) {
  const srcCtx = document.getElementById('chart-sources').getContext('2d');
  const riskCtx = document.getElementById('chart-risks').getContext('2d');

  if (chartSources) chartSources.destroy();
  if (chartRisks) chartRisks.destroy();

  chartSources = new Chart(srcCtx, {
    type: 'bar',
    data: {
      labels: Object.keys(stats.by_source),
      datasets: [{
        label: 'Количество NHI',
        data: Object.values(stats.by_source),
        backgroundColor: ['#38bdf8', '#818cf8', '#a78bfa', '#34d399'],
        borderRadius: 6,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: '#94a3b8' }, grid: { display: false } },
        y: { ticks: { color: '#94a3b8', stepSize: 2 }, grid: { color: '#1e293b' } },
      },
    },
  });

  const riskOrder = ['Critical', 'High', 'Medium', 'Low'];
  chartRisks = new Chart(riskCtx, {
    type: 'doughnut',
    data: {
      labels: riskOrder,
      datasets: [{
        data: riskOrder.map((lvl) => stats.by_risk_level[lvl] || 0),
        backgroundColor: ['#ef4444', '#f97316', '#f59e0b', '#10b981'],
        borderColor: '#0f172a',
        borderWidth: 2,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { position: 'right', labels: { color: '#cbd5e1', boxWidth: 12 } },
      },
    },
  });
}

async function loadInventory() {
  const params = new URLSearchParams();
  const risk = document.getElementById('filter-risk').value;
  const source = document.getElementById('filter-source').value;
  const type = document.getElementById('filter-type').value;
  const search = document.getElementById('filter-search').value.trim();

  if (risk) params.set('risk_level', risk);
  if (source) params.set('source', source);
  if (type) params.set('nhi_type', type);
  if (search) params.set('search', search);

  const res = await fetch(`/api/nhi?${params.toString()}`);
  const data = await res.json();
  if (!risk && !source && !type && !search) {
    allNHI = data.items;
    renderTopCritical(allNHI.slice(0, 5));
  }

  document.getElementById('inventory-count').textContent = `Найдено: ${data.total}`;
  const tbody = document.getElementById('inventory-body');
  tbody.innerHTML = data.items.map((item) => {
    const badge = RISK_BADGE[item.risk_level] || RISK_BADGE.Low;
    const ownerHtml = item.owner
      ? `<span class="text-slate-200">${escapeHtml(item.owner)}</span>`
      : `<span class="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30">ORPHAN</span>`;
    const ttlHtml = item.expires_at
      ? `<span class="text-slate-300">${item.expires_at.slice(0, 10)}</span>`
      : `<span class="text-amber-400 font-medium">Вечный (No TTL)</span>`;
    const permsHtml = (item.permissions || []).slice(0, 3).map((p) =>
      `<span class="inline-block px-1.5 py-0.5 mr-1 mb-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">${escapeHtml(p)}</span>`
    ).join('');

    return `
      <tr class="hover:bg-slate-800/30 transition">
        <td class="py-3 px-4">
          <div class="font-medium text-slate-100">${escapeHtml(item.name)}</div>
          <div class="text-[11px] text-slate-500">${escapeHtml(item.source_location || '')}</div>
        </td>
        <td class="py-3 px-3 text-slate-300">${escapeHtml(item.nhi_type)}</td>
        <td class="py-3 px-3 text-slate-300">${escapeHtml(item.source)}</td>
        <td class="py-3 px-3">${ownerHtml}</td>
        <td class="py-3 px-3">${permsHtml}</td>
        <td class="py-3 px-3">${ttlHtml}</td>
        <td class="py-3 px-3">
          <span class="px-2 py-0.5 rounded-full text-[11px] font-semibold ${badge}">
            ${item.risk_score} · ${item.risk_level}
          </span>
        </td>
        <td class="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
          <button onclick='openLeastPrivilege(${JSON.stringify(item).replaceAll("'", "&#39;")})'
            class="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sky-300 transition">
            Least Privilege
          </button>
          <button onclick="rotateNHI('${item.id}')"
            class="px-2.5 py-1 rounded bg-sky-600/20 hover:bg-sky-600/40 border border-sky-500/40 text-sky-300 transition">
            Ротировать
          </button>
        </td>
      </tr>
    `;
  }).join('');
}

function renderTopCritical(items) {
  const tbody = document.getElementById('top-critical-body');
  tbody.innerHTML = items.map((item) => {
    const badge = RISK_BADGE[item.risk_level] || RISK_BADGE.Low;
    return `
      <tr class="hover:bg-slate-800/30">
        <td class="py-2.5 pr-4 font-medium text-slate-100">${escapeHtml(item.name)}</td>
        <td class="py-2.5 pr-4 text-slate-300">${escapeHtml(item.source)}</td>
        <td class="py-2.5 pr-4 text-slate-300">${item.owner ? escapeHtml(item.owner) : '<span class="text-purple-300">ORPHAN</span>'}</td>
        <td class="py-2.5 pr-4 text-slate-400">${escapeHtml((item.permissions || []).join(', '))}</td>
        <td class="py-2.5 pr-4"><span class="px-2 py-0.5 rounded-full text-[11px] ${badge}">${item.risk_score} · ${item.risk_level}</span></td>
        <td class="py-2.5 text-right">
          <button onclick="rotateNHI('${item.id}')" class="px-2.5 py-1 rounded bg-sky-600/20 hover:bg-sky-600/40 border border-sky-500/40 text-sky-300">Ротировать</button>
        </td>
      </tr>
    `;
  }).join('');
}

async function rotateNHI(id) {
  const res = await fetch(`/api/nhi/${id}/rotate?ttl_days=90`, { method: 'POST' });
  const data = await res.json();
  if (!res.ok) {
    showToast(`Ошибка: ${data.detail || 'не удалось ротировать'}`);
    return;
  }
  showToast(`${data.message} (${data.previous_risk_score} → ${data.new_risk_score})`);
  await refreshAll();
}

function openLeastPrivilege(item) {
  document.getElementById('lp-title').textContent = item.name;
  document.getElementById('lp-subtitle').textContent =
    `${item.nhi_type} · ${item.source} · Risk Score: ${item.risk_score} (${item.risk_level})`;

  const factorsHtml = (item.risk_factors || []).map((f) => `
    <div class="p-3 rounded-lg bg-slate-950 border border-slate-800">
      <div class="flex items-center justify-between mb-1">
        <span class="font-semibold text-red-400">${escapeHtml(f.title)}</span>
        <span class="text-[11px] text-slate-400">+${f.points} баллов</span>
      </div>
      <div class="text-slate-300 mb-1.5">${escapeHtml(f.description)}</div>
      <div class="text-emerald-400">➜ ${escapeHtml(f.recommendation)}</div>
    </div>
  `).join('');

  const recsHtml = !item.risk_factors?.length
    ? `<div class="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">${escapeHtml((item.recommendations || [])[0] || 'Нарушений не выявлено.')}</div>`
    : factorsHtml;

  document.getElementById('lp-content').innerHTML = recsHtml;
  document.getElementById('lp-modal').classList.remove('hidden');
}

function closeModal() {
  document.getElementById('lp-modal').classList.add('hidden');
}

function inferTargetResource(item) {
  const loc = (item.source_location || '').toLowerCase();
  const perms = (item.permissions || []).join(' ').toLowerCase();
  if (perms.includes('cluster-admin') || loc.includes('k8s')) return 'Prod K8s Cluster';
  if (perms.includes('database') || loc.includes('postgres') || loc.includes('db')) return 'Prod PostgreSQL DB';
  if (perms.includes('s3') || perms.includes('aws')) return 'AWS S3 / IAM';
  if (perms.includes('registry') || loc.includes('gitlab')) return 'Container Registry';
  if (item.source === 'Vault') return 'Vault KV Secrets';
  if (item.source === 'CI/CD') return 'Prod Deploy Pipeline';
  return 'Source Code Repo';
}

function renderDependencyGraph() {
  const criticalOnly = document.getElementById('graph-critical-only').checked;
  const subset = criticalOnly
    ? allNHI.filter((i) => i.risk_level === 'Critical' || i.risk_score >= 70)
    : allNHI.slice(0, 14);

  const elements = [];
  const addedNodes = new Set();

  subset.forEach((item) => {
    const srcId = `src_${item.source}`;
    const nhiId = `nhi_${item.id}`;
    const tgtName = inferTargetResource(item);
    const tgtId = `tgt_${tgtName}`;
    const isCrit = item.risk_level === 'Critical' || item.risk_score >= 75;

    if (!addedNodes.has(srcId)) {
      addedNodes.add(srcId);
      elements.push({ data: { id: srcId, label: item.source, kind: 'source' } });
    }
    if (!addedNodes.has(tgtId)) {
      addedNodes.add(tgtId);
      elements.push({ data: { id: tgtId, label: tgtName, kind: 'target' } });
    }
    elements.push({
      data: {
        id: nhiId,
        label: item.name.split('/').pop(),
        kind: isCrit ? 'nhi_critical' : 'nhi_warn',
        meta: item,
        targetName: tgtName,
      },
    });
    elements.push({
      data: {
        id: `e1_${item.id}`,
        source: srcId,
        target: nhiId,
        critical: isCrit ? 'yes' : 'no',
      },
    });
    elements.push({
      data: {
        id: `e2_${item.id}`,
        source: nhiId,
        target: tgtId,
        critical: isCrit ? 'yes' : 'no',
      },
    });
  });

  if (cyInstance) cyInstance.destroy();
  cyInstance = cytoscape({
    container: document.getElementById('cy'),
    elements,
    layout: { name: 'breadthfirst', directed: true, padding: 24, spacingFactor: 1.25 },
    style: [
      {
        selector: 'node',
        style: {
          label: 'data(label)',
          color: '#e2e8f0',
          'font-size': '10px',
          'text-valign': 'bottom',
          'text-margin-y': 5,
          width: 28,
          height: 28,
        },
      },
      { selector: 'node[kind="source"]', style: { 'background-color': '#0ea5e9', shape: 'round-rectangle' } },
      { selector: 'node[kind="target"]', style: { 'background-color': '#10b981', shape: 'diamond' } },
      { selector: 'node[kind="nhi_warn"]', style: { 'background-color': '#f59e0b' } },
      {
        selector: 'node[kind="nhi_critical"]',
        style: { 'background-color': '#ef4444', 'border-width': 2, 'border-color': '#fca5a5' },
      },
      {
        selector: 'edge',
        style: {
          width: 1.8,
          'line-color': '#475569',
          'target-arrow-color': '#475569',
          'target-arrow-shape': 'triangle',
          'curve-style': 'bezier',
        },
      },
      {
        selector: 'edge[critical="yes"]',
        style: { width: 2.5, 'line-color': '#ef4444', 'target-arrow-color': '#ef4444' },
      },
    ],
  });

  cyInstance.on('tap', 'node', (evt) => {
    const d = evt.target.data();
    const box = document.getElementById('graph-inspector');
    if (d.meta) {
      const m = d.meta;
      box.innerHTML = `
        <div class="font-semibold text-slate-100">${escapeHtml(m.name)}</div>
        <div class="text-slate-400">Источник: <span class="text-slate-200">${escapeHtml(m.source)}</span></div>
        <div class="text-slate-400">Целевой ресурс: <span class="text-emerald-400">${escapeHtml(d.targetName)}</span></div>
        <div class="text-slate-400">Владелец: <span class="text-slate-200">${escapeHtml(m.owner || 'ORPHAN')}</span></div>
        <div class="text-slate-400">Права: <span class="text-amber-300">${escapeHtml((m.permissions || []).join(', '))}</span></div>
        <div class="pt-2 text-[11px] text-sky-300">
          ${m.owner ? 'Рекомендуется урезать права перед ротацией и уведомить владельца.' : 'Владелец отсутствует — безопасный кандидат на блокировку после аудита логов.'}
        </div>
      `;
    } else {
      box.innerHTML = `<div class="font-semibold text-slate-100">${escapeHtml(d.label)}</div><div class="text-slate-400">Узел инфраструктуры (${escapeHtml(d.kind)}).</div>`;
    }
  });
}

function fitGraph() {
  if (cyInstance) cyInstance.fit(undefined, 25);
}

// Express Scanner
document.getElementById('scan-file-input').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  await uploadAndScan(file);
  e.target.value = '';
});

async function uploadAndScan(file) {
  const form = new FormData();
  form.append('file', file);
  const res = await fetch('/api/scan/upload', { method: 'POST', body: form });
  const data = await res.json();
  if (!res.ok) {
    showToast(`Ошибка сканирования: ${data.detail}`);
    return;
  }
  renderScanResults(data);
  await refreshAll();
}

async function runDemoScan(kind) {
  if (kind === 'k8s') {
    const yaml = `apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: ci-deployer\n  namespace: prod\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: ci-deployer-admin\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n  - kind: ServiceAccount\n    name: ci-deployer\n    namespace: prod\n`;
    await uploadAndScan(new File([yaml], 'k8s-rbac.yaml', { type: 'text/yaml' }));
  } else {
    const env = `AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nGITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwx\n`;
    await uploadAndScan(new File([env], '.env.leaked', { type: 'text/plain' }));
  }
}

function renderScanResults(data) {
  const box = document.getElementById('scan-results-box');
  box.classList.remove('hidden');
  document.getElementById('scan-results-title').textContent = `Файл: ${data.filename}`;
  document.getElementById('scan-results-badge').textContent = `${data.scanner_used} · Найдено: ${data.findings_count}`;

  const list = document.getElementById('scan-results-list');
  if (!data.findings.length) {
    list.innerHTML = `<div class="text-xs text-emerald-400">Утечек секретов и избыточных прав не обнаружено.</div>`;
    return;
  }

  list.innerHTML = data.findings.map((f) => {
    const badge = RISK_BADGE[f.risk_level] || RISK_BADGE.Low;
    return `
      <div class="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2 text-xs">
        <div class="flex items-center justify-between">
          <div class="font-semibold text-slate-100">${escapeHtml(f.name)} <span class="text-slate-500 font-normal">(${escapeHtml(f.nhi_type)})</span></div>
          <span class="px-2 py-0.5 rounded-full font-semibold ${badge}">${f.risk_score} · ${f.risk_level}</span>
        </div>
        <div class="text-slate-400">Локация: ${escapeHtml(f.source_location || '')} ${f.secret_preview ? `· Секрет: <code>${escapeHtml(f.secret_preview)}</code>` : ''}</div>
        <div class="text-amber-300">Права: ${escapeHtml((f.permissions || []).join(', '))}</div>
        <div class="text-emerald-400">${(f.recommendations || []).map((r) => `• ${escapeHtml(r)}`).join('<br/>')}</div>
      </div>
    `;
  }).join('');
}

async function loadAuditLog() {
  const eventType = document.getElementById('audit-filter-type').value;
  const params = new URLSearchParams({ limit: '100' });
  if (eventType) params.set('event_type', eventType);
  const res = await fetch(`/api/audit-log?${params.toString()}`);
  const data = await res.json();

  document.getElementById('audit-body').innerHTML = data.items.map((row) => `
    <tr class="hover:bg-slate-800/30">
      <td class="py-2.5 px-4 text-slate-400 whitespace-nowrap">${row.timestamp.replace('T', ' ').slice(0, 19)}</td>
      <td class="py-2.5 px-3"><span class="px-2 py-0.5 rounded bg-slate-800 text-sky-300 border border-slate-700">${escapeHtml(row.event_type)}</span></td>
      <td class="py-2.5 px-3 text-slate-200">${escapeHtml(row.nhi_name || '—')}</td>
      <td class="py-2.5 px-3 text-slate-400">${escapeHtml(row.actor)}</td>
      <td class="py-2.5 px-3 text-slate-300">${escapeHtml(row.details)}</td>
      <td class="py-2.5 px-4 text-slate-400 whitespace-nowrap">${escapeHtml(row.compliance_standard)}</td>
    </tr>
  `).join('');
}

// Filter listeners
['filter-risk', 'filter-source', 'filter-type'].forEach((id) => {
  document.getElementById(id).addEventListener('change', loadInventory);
});
document.getElementById('filter-search').addEventListener('input', loadInventory);
document.getElementById('graph-critical-only').addEventListener('change', renderDependencyGraph);
document.getElementById('audit-filter-type').addEventListener('change', loadAuditLog);

// Initial load
refreshAll();
