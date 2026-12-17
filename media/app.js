/* IAM Policy Analyzer dashboard */
(function () {
  const { h, clear, fmt, post, on, badge, hero, btn, kpis, card, empty, table, segmented } = UI;
  const app = document.getElementById('app');
  const INIT = window.__INITIAL__ || {};
  const LEVELS = ['List', 'Read', 'Write', 'Permissions', 'Tagging'];
  const KIND = { identity: 'Identity policy', resource: 'Resource policy', trust: 'Trust policy' };
  let data = null; let pIdx = 0; let ws = null; let sim = null; let tabsApi = null; let scanning = false;

  on('analysis', (d) => { data = d; pIdx = 0; sim = null; render(); });
  on('workspace', (w) => { ws = w; scanning = false; if (tabsApi && tabsApi.active === 'workspace') tabsApi.select('workspace'); else if (!data) render(); });
  on('simResult', (r) => { sim = r; if (simHost) renderSim(); });
  on('showTab', (t) => { if (tabsApi) tabsApi.select(t.tab); });

  const pol = () => data.policies[pIdx];
  const scoreStatus = (s) => s >= 90 ? 'good' : s >= 70 ? 'warning' : s >= 50 ? 'serious' : 'critical';
  const open = (line) => data.file && post('openFile', { file: data.file, line });

  function render() {
    clear(app);
    const p = data && data.policies.length ? pol() : null;
    app.appendChild(hero({ icon: '🛡', title: 'IAM Policy Analyzer', subtitle: p ? `${data.name} · ${p.label}` : 'Find over-privileged statements, privilege escalation paths and broken S3 ARNs in IAM policies',
      meta: p ? [KIND[p.kind], `${p.statements.length} statements`] : [],
      actions: [btn('✎ Paste policy', () => { data = null; render(); }), btn('⟳ Scan workspace', () => { scanning = true; ws = null; post('scan'); if (p) tabsApi.select('workspace'); else render(); }, { kind: 'primary' })] }));
    if (!p) { tabsApi = null; if (ws || scanning || INIT.tab === 'workspace') return renderWorkspaceOnly(); return renderInput(); }
    if (data.policies.length > 1) app.appendChild(h('div', { class: 'row mt-16' }, h('span', { class: 'muted' }, 'Policy'), segmented(data.policies.map((x, i) => ({ label: x.label, value: i })), pIdx, (v) => { pIdx = v; sim = null; render(); })));
    const c = { critical: 0, serious: 0, warning: 0, info: 0 }; p.findings.forEach((f) => { c[f.severity]++; });
    const allow = p.statements.filter((s) => s.effect === 'Allow');
    const services = Object.keys(p.matrix);
    app.appendChild(kpis([
      { label: 'Security score', value: p.score + '/100', status: scoreStatus(p.score), foot: `${c.critical} critical · ${c.serious} serious` },
      { label: 'Escalation paths', value: String(p.escalation.length), status: p.escalation.length ? 'critical' : 'good', foot: p.escalation.length ? p.escalation[0].id : 'none detected' },
      { label: 'Statements', value: String(p.statements.length), foot: `${allow.length} allow · ${p.statements.length - allow.length} deny` },
      { label: 'Services', value: services.includes('*') ? 'All' : String(services.length), status: services.includes('*') ? 'critical' : '', foot: services.filter((s) => s !== '*').slice(0, 4).join(', ') || '—' },
      { label: 'Wildcard grants', value: String(allow.reduce((a, s) => a + s.actions.filter((x) => x.includes('*')).length + (s.resources.includes('*') ? 1 : 0), 0)), foot: 'actions or resources with *' }
    ]));
    const host = h('div'); app.appendChild(host);
    tabsApi = UI.tabs(host, [
      { id: 'overview', label: 'Overview', render: renderOverview },
      { id: 'findings', label: 'Findings', count: p.findings.length, render: renderFindings },
      { id: 'statements', label: 'Statements', count: p.statements.length, render: renderStatements },
      { id: 'simulator', label: 'Simulator', render: renderSimulator },
      { id: 'workspace', label: 'Workspace', count: ws ? ws.policies.length : undefined, render: renderWorkspace }
    ], { key: 'main', active: INIT.tab || undefined });
    INIT.tab = null;
  }

  function renderInput() {
    const ta = h('textarea', { class: 'input', rows: 18, placeholder: '{\n  "Version": "2012-10-17",\n  "Statement": [ ... ]\n}' });
    const grid = h('div', { class: 'grid' });
    grid.appendChild(card('Paste an IAM policy (identity, resource or trust policy)', [ta, h('div', { class: 'row mt-12' },
      btn('Analyze', () => { if (ta.value.trim()) post('analyzeText', { text: ta.value }); else UI.toast('Paste a policy first'); }, { kind: 'primary' }))], { span: 8 }));
    grid.appendChild(card('What gets checked', h('div', { class: 'stack' },
      ...[['critical', 'Admin access, public principals, escalation paths'], ['serious', 'Service wildcards, NotAction, PassRole on *, secrets on *'], ['serious', 'S3 bucket vs object ARN mismatches'], ['warning', 'Write actions on *, destructive actions, malformed actions'], ['info', 'TLS enforcement, conditions, cross-account trust']].map(([s, t]) => h('div', { class: 'row' }, badge(s), h('span', null, t))),
      h('div', { class: 'muted' }, 'Open any .json or .tf file containing a policy to get inline diagnostics and quick fixes.')), { span: 4 }));
    app.appendChild(grid);
  }

  function matrixEl(p) {
    const svcs = Object.keys(p.matrix).sort((a, b) => (a === '*' ? -1 : b === '*' ? 1 : a.localeCompare(b)));
    if (!svcs.length) return empty('∅', 'No Allow statements', '');
    return Charts.heatmap({ rows: svcs.map((s) => s === '*' ? 'ALL services' : s), cols: LEVELS, values: svcs.map((s) => LEVELS.map((l) => p.matrix[s][l] === 'all' ? 2 : p.matrix[s][l] === 'scoped' ? 1 : 0)) },
      { labelWidth: 120, cellHeight: 24, valueLabel: 'Access', fmt: (v) => v === 2 ? 'All resources' : v === 1 ? 'Specific resources' : 'None', showValues: true, cellText: (v) => v === 2 ? 'ALL' : '●',
        color: (v, i, j) => v === 0 ? 'var(--surface-2)' : v === 2 ? (LEVELS[j] === 'Permissions' || LEVELS[j] === 'Write' ? 'var(--critical)' : 'var(--serious)') : 'var(--q3)', ariaLabel: 'Access level matrix' });
  }

  function renderOverview(el) {
    const p = pol(); const grid = h('div', { class: 'grid' }); el.appendChild(grid);
    grid.appendChild(card('Security score', Charts.gauge(p.score, { caption: `${KIND[p.kind]} with ${p.findings.length} finding${p.findings.length === 1 ? '' : 's'}.` }), { span: 4 }));
    grid.appendChild(card('Access level matrix', [matrixEl(p), h('div', { class: 'row wrap mt-8 subtle', style: { fontSize: '12px', gap: '14px' } },
      h('span', null, '● scoped to specific ARNs'), h('span', null, 'ALL = Resource "*" (red for Write / Permissions)'))], { span: 8, hint: 'service × access level' }));
    const esc = p.escalation;
    grid.appendChild(card('Privilege escalation paths', esc.length ? h('div', { class: 'stack' }, esc.map((e) => h('div', { class: 'callout critical', style: { marginTop: 0 } }, badge('critical', 'Escalation'),
      h('div', null, h('b', null, e.id), h('div', { class: 'muted' }, e.detail), e.via.length ? h('div', { class: 'row wrap mt-8', style: { gap: '6px' } }, e.via.map((v, i) => [i ? h('span', { class: 'subtle' }, '+') : null, h('code', null, v.action), v.sid ? h('span', { class: 'subtle' }, `(${v.sid})`) : null])) : null))))
      : empty('✓', 'No escalation paths', 'None of the 16 known IAM privilege-escalation combinations are allowed.'), { span: 6 }));
    grid.appendChild(card('Top findings', UI.findingsList(p.findings.slice().sort((a, b) => ({ critical: 0, serious: 1, warning: 2, info: 3 })[a.severity] - ({ critical: 0, serious: 1, warning: 2, info: 3 })[b.severity]).slice(0, 5).map((f) => ({ ...f, location: `line ${f.line + 1}` })), { onClick: (f) => open(f.line) }), { span: 6, tools: [btn('All →', () => tabsApi.select('findings'), { sm: true, kind: 'ghost' })] }));
    const sev = ['critical', 'serious', 'warning', 'info'].map((s) => ({ label: s[0].toUpperCase() + s.slice(1), value: p.findings.filter((f) => f.severity === s).length, status: s }));
    grid.appendChild(card('Findings by severity', Charts.donut(sev, { sort: false, valueLabel: 'Findings', fmt: fmt.num, centerLabel: 'findings' }), { span: 4 }));
    const byStmt = p.statements.map((s) => ({ label: s.sid || `Statement ${s.idx + 1}`, value: p.findings.filter((f) => f.stmt === s.idx).length, color: 'var(--s2)', onClick: () => open(s.line) })).filter((x) => x.value).sort((a, b) => b.value - a.value);
    grid.appendChild(card('Riskiest statements', Charts.hbars(byStmt, { fmt: fmt.num, valueLabel: 'Findings', emptyText: 'No statement has findings' }), { span: 8 }));
  }

  function renderFindings(el) {
    const p = pol();
    el.appendChild(h('div', { class: 'grid' }, card(null, UI.findingsList(p.findings.map((f) => ({ ...f, location: `line ${f.line + 1}${f.stmt !== null ? ' · ' + (p.statements[f.stmt].sid || 'statement ' + (f.stmt + 1)) : ''}` })), { onClick: (f) => open(f.line), emptyTitle: 'No findings', emptyText: 'This policy follows least-privilege best practices.' }), { span: 12 })));
  }

  function renderStatements(el) {
    const p = pol();
    el.appendChild(h('div', { class: 'grid' }, card(null, table(p.statements.map((s) => ({ ...s, n: p.findings.filter((f) => f.stmt === s.idx).length })), [
      { key: 'idx', label: '#', num: true, fmt: (v) => v + 1 },
      { key: 'sid', label: 'Sid', render: (r) => r.sid || h('span', { class: 'subtle' }, '—') },
      { key: 'effect', label: 'Effect', render: (r) => badge(r.effect === 'Allow' ? 'good' : 'critical', r.effect) },
      { key: 'actions', label: 'Actions', sortable: false, render: (r) => h('div', { class: 'mono', style: { fontSize: '11.5px' } }, (r.actions.length ? r.actions : r.notActions.map((a) => 'NOT ' + a)).join('\n').split('\n').map((a) => h('div', { style: { color: a.includes('*') ? 'var(--serious-ink, var(--serious))' : '' } }, a))) },
      { key: 'resources', label: 'Resources / principals', sortable: false, render: (r) => h('div', { class: 'mono', style: { fontSize: '11.5px' } }, (r.resources.length ? r.resources : r.notResources.map((a) => 'NOT ' + a)).concat(r.principals.map((x) => '👤 ' + x)).map((a) => h('div', null, a))) },
      { key: 'condition', label: 'Condition', sortable: false, render: (r) => r.condition ? h('code', { title: JSON.stringify(r.condition, null, 2) }, Object.keys(r.condition).join(', ')) : h('span', { class: 'subtle' }, '—') },
      { key: 'n', label: 'Findings', num: true, render: (r) => r.n ? badge(p.findings.filter((f) => f.stmt === r.idx).some((f) => f.severity === 'critical') ? 'critical' : 'warning', String(r.n)) : badge('good', '0') }
    ], { onRowClick: (r) => open(r.line), placeholder: 'Filter statements…' }), { span: 12, flush: true })));
  }

  let simHost = null;
  function renderSimulator(el) {
    const p = pol();
    const act = h('input', { class: 'input mono', value: UI.getState('simAction', 's3:GetObject'), placeholder: 's3:GetObject', style: { width: '100%' } });
    const res = h('input', { class: 'input mono', value: UI.getState('simRes', 'arn:aws:s3:::acme-raw-zone/sales/2024/01/part-0000.parquet'), placeholder: 'arn:aws:s3:::bucket/key', style: { width: '100%' } });
    const runSim = () => { UI.setState('simAction', act.value.trim()); UI.setState('simRes', res.value.trim()); post('simulate', { documents: data.policies.map((x) => x.document), action: act.value.trim(), resource: res.value.trim() }); };
    [act, res].forEach((i) => i.addEventListener('keydown', (e) => { if (e.key === 'Enter') runSim(); }));
    const quick = h('div', { class: 'row wrap mt-12', style: { gap: '6px' } }, [['s3:GetObject', res.value], ['s3:ListBucket', 'arn:aws:s3:::acme-raw-zone'], ['iam:PassRole', 'arn:aws:iam::123456789012:role/Admin'], ['glue:StartJobRun', 'arn:aws:glue:us-east-1:123456789012:job/nightly'], ['secretsmanager:GetSecretValue', 'arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db']].map(([a, r]) => btn(a, () => { act.value = a; res.value = r; runSim(); }, { sm: true })));
    simHost = h('div', { class: 'mt-16' });
    el.appendChild(h('div', { class: 'grid' }, card(`Simulate a request against ${data.policies.length > 1 ? 'all ' + data.policies.length + ' policies in this file' : 'this policy'}`, [
      h('div', { class: 'opts', style: { display: 'grid', gridTemplateColumns: '1fr 2fr auto', gap: '12px', alignItems: 'end' } },
        h('label', { class: 'field' }, 'Action', act), h('label', { class: 'field' }, 'Resource ARN', res), btn('▶ Evaluate', runSim, { kind: 'primary' })), quick, simHost], { span: 12 })));
    if (sim) renderSim(); else runSim();
    void p;
  }
  function renderSim() {
    clear(simHost);
    const r = sim; const D = { allowed: ['good', 'Allowed'], explicitDeny: ['critical', 'Explicitly denied'], implicitDeny: ['serious', 'Implicitly denied (no matching Allow)'], 'conditional-allow': ['warning', 'Allowed if conditions match'], 'conditional-deny': ['warning', 'Denied if conditions match'] }[r.decision];
    simHost.appendChild(h('div', { class: 'callout ' + (D[0] === 'good' ? 'good' : D[0] === 'critical' ? 'critical' : 'warning') }, badge(D[0], D[1]),
      h('div', null, h('code', null, r.action), ' on ', h('code', null, r.resource || '*'), r.by ? h('div', { class: 'muted mt-8' }, `Decided by ${r.by.sid || 'statement ' + (r.by.stmt + 1)} (${r.by.effect})`) : null)));
    simHost.appendChild(h('div', { class: 'mt-12' }, table(r.trace.map((t) => ({ ...t, name: (data.policies.length > 1 ? data.policies[t.policy].label + ' · ' : '') + (t.sid || 'Statement ' + (t.stmt + 1)) })), [
      { key: 'name', label: 'Statement' }, { key: 'effect', label: 'Effect' },
      { key: 'actionMatch', label: 'Action', render: (t) => t.actionMatch ? badge('good', 'match') : h('span', { class: 'subtle' }, 'no') },
      { key: 'resourceMatch', label: 'Resource', render: (t) => t.resourceMatch ? badge('good', 'match') : h('span', { class: 'subtle' }, 'no') },
      { key: 'conditional', label: 'Condition', render: (t) => t.conditional ? badge('warning', 'has conditions') : '' },
      { key: 'matched', label: 'Applies', render: (t) => t.matched ? badge(t.effect === 'Deny' ? 'critical' : 'good', t.effect === 'Deny' ? 'Deny' : 'Allow') : h('span', { class: 'subtle' }, '—') }
    ], { search: false })));
  }

  function renderWorkspaceOnly() {
    const body = h('div'); app.appendChild(body); renderWorkspace(body);
  }
  function renderWorkspace(el) {
    if (!ws) { if (!scanning) { scanning = true; post('scan'); } el.appendChild(h('div', { class: 'boot' }, h('span', { class: 'spinner' }), h('div', { class: 'mt-8' }, 'Scanning *.json and *.tf files for IAM policies…'))); return; }
    if (!ws.policies.length) { el.appendChild(empty('🛡', 'No IAM policies found', `Scanned ${ws.files} JSON / Terraform files.`)); return; }
    const P = ws.policies; const crit = P.filter((p) => p.counts.critical).length;
    el.appendChild(kpis([
      { label: 'Policies', value: String(P.length), foot: `in ${new Set(P.map((p) => p.rel)).size} files` },
      { label: 'Average score', value: Math.round(P.reduce((a, p) => a + p.score, 0) / P.length) + '/100', status: scoreStatus(P.reduce((a, p) => a + p.score, 0) / P.length) },
      { label: 'With critical findings', value: String(crit), status: crit ? 'critical' : 'good' },
      { label: 'Escalation paths', value: String(P.reduce((a, p) => a + p.escalation, 0)), status: P.some((p) => p.escalation) ? 'critical' : 'good' }
    ]));
    const grid = h('div', { class: 'grid' }); el.appendChild(grid);
    grid.appendChild(card('Lowest scores', Charts.hbars(P.slice(0, 12).map((p) => ({ label: p.label, value: p.score, status: scoreStatus(p.score), onClick: () => post('openPolicy', { file: p.file }) })), { max: 100, fmt: (v) => v + '/100', valueLabel: 'Score' }), { span: 5 }));
    grid.appendChild(card('All policies', table(P, [
      { key: 'label', label: 'Policy', render: (r) => h('div', null, h('div', { style: { fontWeight: 600 } }, r.label), h('div', { class: 'subtle mono' }, `${r.rel}:${r.line + 1}`)) },
      { key: 'kind', label: 'Type', render: (r) => h('span', { class: 'pill' }, KIND[r.kind]) },
      { key: 'score', label: 'Score', num: true, render: (r) => badge(scoreStatus(r.score), r.score + '/100') },
      { key: 'crit', label: 'Critical', num: true, sortValue: (r) => r.counts.critical, render: (r) => String(r.counts.critical) },
      { key: 'ser', label: 'Serious', num: true, sortValue: (r) => r.counts.serious, render: (r) => String(r.counts.serious) },
      { key: 'escalation', label: 'Escalation', num: true }
    ], { onRowClick: (r) => post('openPolicy', { file: r.file }), sort: { key: 'score', dir: 'asc' } }), { span: 7, flush: true }));
  }

  render();
  post('ready');
})();
