'use strict';
const vscode = require('vscode');
const path = require('path');
const { analyze, simulate, levelOf } = require('./lib/policy');
const { createPanel, findFiles, readText, relPath } = require('./lib/panel');

const VIEW = 'iamAnalyzer.dashboard';
const SEV = { critical: vscode.DiagnosticSeverity.Error, serious: vscode.DiagnosticSeverity.Warning, warning: vscode.DiagnosticSeverity.Warning, info: vscode.DiagnosticSeverity.Information };
let current = null;

function cfg() { return vscode.workspace.getConfiguration('iamAnalyzer'); }
function relevant(doc) {
  if (!['json', 'jsonc', 'terraform', 'hcl', 'plaintext'].includes(doc.languageId) && !/\.(json|tf)$/i.test(doc.fileName)) return false;
  const t = doc.getText(); return t.length < 3e6 && /"Statement"/.test(t);
}
function analyzeDoc(doc) { return analyze(doc.getText(), doc.fileName); }

function refresh(doc, coll) {
  if (!cfg().get('diagnostics', true) || !relevant(doc)) { coll.delete(doc.uri); return; }
  const r = analyzeDoc(doc); const diags = [];
  const minRank = { info: 3, warning: 2, serious: 1, critical: 0 }[cfg().get('minSeverity', 'warning')];
  if (r.error && /\.json$/i.test(doc.fileName)) { /* let the JSON language service report syntax errors */ }
  r.policies.forEach((p) => p.findings.forEach((f) => {
    if ({ info: 3, warning: 2, serious: 1, critical: 0 }[f.severity] > minRank) return;
    const d = new vscode.Diagnostic(new vscode.Range(doc.positionAt(f.start), doc.positionAt(f.end)), `${f.title}. ${f.detail}`, SEV[f.severity]);
    d.source = 'IAM Policy Analyzer'; d.code = { value: f.code, target: vscode.Uri.parse('https://github.com/Imudaypamu/iam-policy-analyzer#checks') }; d.fix = f.fix;
    diags.push(d);
  }));
  coll.set(doc.uri, diags);
}

class Fixes {
  provideCodeActions(doc, range, ctx) {
    const out = [];
    for (const d of ctx.diagnostics.filter((x) => x.source === 'IAM Policy Analyzer')) {
      const code = d.code && d.code.value;
      if (code === 'IAM009' && /Missing/.test(d.message)) {
        const text = doc.getText(); const r = analyze(text, doc.fileName).policies.find((p) => p.findings.some((f) => f.code === 'IAM009'));
        if (r) { const a = new vscode.CodeAction('Add "Version": "2012-10-17"', vscode.CodeActionKind.QuickFix); a.edit = new vscode.WorkspaceEdit(); a.edit.insert(doc.uri, doc.positionAt(r.start + 1), '\n  "Version": "2012-10-17",'); a.diagnostics = [d]; a.isPreferred = true; out.push(a); }
      }
      if (code === 'IAM008') {
        const txt = doc.getText(d.range);
        const m = txt.match(/"(arn:aws[\w-]*:s3:::[^"/]+)(\/[^"]*)?"/);
        if (m) {
          const add = m[2] ? `"${m[1]}"` : `"${m[1]}/*"`;
          const a = new vscode.CodeAction(`Add ${add} to Resource`, vscode.CodeActionKind.QuickFix); a.edit = new vscode.WorkspaceEdit();
          if (txt.trim().startsWith('[')) a.edit.insert(doc.uri, d.range.end.translate(0, -1), `, ${add}`); else a.edit.replace(doc.uri, d.range, `[${txt}, ${add}]`);
          a.diagnostics = [d]; a.isPreferred = true; out.push(a);
        }
      }
      const doc2 = new vscode.CodeAction(`Explain ${code} in IAM dashboard`, vscode.CodeActionKind.Empty); doc2.command = { command: 'iamAnalyzer.analyzeFile', title: 'Open' }; out.push(doc2);
    }
    return out;
  }
}

const hover = {
  provideHover(doc, pos) {
    if (!relevant(doc)) return null;
    const range = doc.getWordRangeAtPosition(pos, /"[a-z0-9-]+:[A-Za-z0-9*?]+"/);
    if (!range) return null;
    const action = doc.getText(range).slice(1, -1);
    const lv = levelOf(action);
    const md = new vscode.MarkdownString(`**${action}**  \nAccess level: ${lv.map((l) => `\`${l}\``).join(', ')}${/\*/.test(action) ? '  \n⚠️ Wildcard: matches every action with this prefix, including future ones.' : ''}`);
    return new vscode.Hover(md, range);
  }
};

async function scanWorkspace() {
  const files = await findFiles('**/*.{json,tf}', undefined, cfg().get('maxFiles', 4000));
  const out = [];
  await Promise.all(files.map(async (uri) => {
    let text; try { text = await readText(uri); } catch (_) { return; }
    if (text.length > 3e6 || !/"Statement"/.test(text)) return;
    const r = analyze(text, uri.fsPath);
    r.policies.forEach((p) => out.push({ file: uri.fsPath, rel: relPath(uri), label: p.label, kind: p.kind, score: p.score, line: text.slice(0, p.start).split('\n').length - 1, counts: count(p.findings), escalation: p.escalation.length, statements: p.statements.length }));
  }));
  out.sort((a, b) => a.score - b.score);
  return { policies: out, files: files.length };
}
function count(f) { const c = { critical: 0, serious: 0, warning: 0, info: 0 }; f.forEach((x) => { c[x.severity]++; }); return c; }

function payloadFor(doc) {
  const r = analyzeDoc(doc);
  const lineOf = (off) => doc.positionAt(off).line;
  r.policies.forEach((p) => { p.line = lineOf(p.start); p.findings.forEach((f) => { f.line = lineOf(f.start); }); p.statements.forEach((s) => { s.line = lineOf(s.start); }); });
  return { file: doc.uri.scheme === 'file' ? doc.uri.fsPath : null, name: path.basename(doc.fileName), ...r };
}

function show(context, payload, tab) {
  const { panel, reused, post } = createPanel(context, {
    viewType: VIEW, title: 'IAM Policy Analyzer', script: 'app.js',
    initial: { tab: tab || null },
    onMessage: async (msg, _p, postMsg) => {
      const p = msg.payload || {};
      if (msg.type === 'ready') { if (current && current.pending) { postMsg(current.pending.type, current.pending.data); current.pending = null; } }
      else if (msg.type === 'simulate') postMsg('simResult', { ...simulate(p.documents, p.action, p.resource), action: p.action, resource: p.resource });
      else if (msg.type === 'scan') postMsg('workspace', await scanWorkspace());
      else if (msg.type === 'analyzeText') {
        const doc = await vscode.workspace.openTextDocument({ language: 'json', content: p.text });
        postMsg('analysis', payloadFor(doc));
      } else if (msg.type === 'openPolicy') {
        const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(p.file));
        postMsg('analysis', payloadFor(doc));
      }
    }
  });
  const pending = payload ? { type: 'analysis', data: payload } : null;
  if (!reused) { current = { panel, post, pending }; panel.onDidDispose(() => { current = null; }); }
  else { if (payload) post('analysis', payload); if (tab) post('showTab', { tab }); }
}

function activate(context) {
  const coll = vscode.languages.createDiagnosticCollection('iamAnalyzer');
  const run = (d) => refresh(d, coll);
  vscode.workspace.textDocuments.forEach(run);
  let timer = null;
  context.subscriptions.push(coll,
    vscode.workspace.onDidOpenTextDocument(run),
    vscode.workspace.onDidChangeTextDocument((e) => { clearTimeout(timer); timer = setTimeout(() => run(e.document), 350); }),
    vscode.workspace.onDidCloseTextDocument((d) => coll.delete(d.uri)),
    vscode.languages.registerCodeActionsProvider([{ language: 'json' }, { language: 'jsonc' }, { language: 'terraform' }, { pattern: '**/*.tf' }], new Fixes(), { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }),
    vscode.languages.registerHoverProvider([{ language: 'json' }, { language: 'jsonc' }, { language: 'terraform' }, { pattern: '**/*.tf' }], hover),
    vscode.commands.registerCommand('iamAnalyzer.analyzeFile', async (uri) => {
      const doc = uri && uri.fsPath ? await vscode.workspace.openTextDocument(uri) : vscode.window.activeTextEditor && vscode.window.activeTextEditor.document;
      if (!doc) { show(context, null); return; }
      const p = payloadFor(doc);
      if (!p.policies.length) vscode.window.showWarningMessage(p.error ? `IAM Policy Analyzer: ${p.error.message}` : 'IAM Policy Analyzer: no policy document ("Statement") found in this file.');
      show(context, p.policies.length ? p : null);
    }),
    vscode.commands.registerCommand('iamAnalyzer.open', () => show(context, null)),
    vscode.commands.registerCommand('iamAnalyzer.workspace', () => show(context, null, 'workspace')),
    vscode.commands.registerCommand('iamAnalyzer.openSample', async () => {
      const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(path.join(context.extensionPath, 'samples', 'data-engineer-role-policy.json')));
      show(context, payloadFor(doc));
    })
  );
  return { analyze, simulate };
}
function deactivate() {}
module.exports = { activate, deactivate };
