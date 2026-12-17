'use strict';
/**
 * IAM policy analysis: extraction (JSON, CloudFormation JSON, Terraform heredocs), 20 security checks,
 * privilege-escalation paths, access-level matrix and a request simulator.
 */
const { parseWithPos, plain } = require('./jsonpos');

const arr = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
const nodeArr = (n) => (!n ? [] : n.type === 'array' ? n.items : [n]);

// ------------------------------------------------------------------ matching
const reCache = new Map();
function globRe(p, ci) {
  const k = (ci ? 'i:' : 's:') + p; let r = reCache.get(k);
  if (!r) { r = new RegExp('^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', ci ? 'i' : ''); reCache.set(k, r); }
  return r;
}
const actionMatch = (pattern, action) => globRe(pattern, true).test(action);
const resourceMatch = (pattern, arn) => globRe(pattern.replace(/\$\{[^}]+\}/g, '*'), false).test(arn);

// ------------------------------------------------------------------ access levels
const LEVELS = ['List', 'Read', 'Write', 'Permissions', 'Tagging'];
function levelOf(action) {
  const name = (action.split(':')[1] || action);
  if (name === '*') return LEVELS.slice();
  const base = name.replace(/\*$/, '');
  if (/^(Tag|Untag)/.test(base)) return ['Tagging'];
  if (/(Policy|Permission|PassRole|AccessKey|LoginProfile|AssumeRole|Grant|AddUserToGroup|UpdateAssumeRolePolicy|SetDefaultPolicyVersion|Acl)/.test(base) && !/^(Get|List|Describe)/.test(base)) return ['Permissions'];
  if (/^(List|Describe)/.test(base)) return name.endsWith('*') && base.length <= 4 ? ['List'] : ['List'];
  if (/^(Get|Read|Select|Query|Scan|Search|BatchGet|Lookup|Head|View|Export|Download|Decrypt|Retrieve)/.test(base)) return base === 'Get' || base === '' ? ['Read'] : ['Read'];
  if (!base) return LEVELS.slice();
  return ['Write'];
}

// ------------------------------------------------------------------ extraction
/** Find policy documents in a file. Returns [{ doc (positioned node), base, label }] */
function extract(text, fileName = '') {
  const docs = [];
  const visit = (node, label) => {
    if (!node) return;
    if (node.type === 'object') {
      if (node.get('Statement')) { docs.push({ node, label }); return; }
      node.props.forEach((p) => visit(p.node, p.key === 'PolicyDocument' || p.key === 'AssumeRolePolicyDocument' ? p.key : label || p.key));
    } else if (node.type === 'array') node.items.forEach((x) => visit(x, label));
  };
  const t = text.trim();
  if (t.startsWith('{') || t.startsWith('[')) {
    try { visit(parseWithPos(text), null); } catch (e) { return { docs, error: { message: e.message, offset: e.offset || 0 } }; }
  }
  // Terraform / shell heredocs and JSON strings inside other files
  if (!docs.length) {
    const re = /<<-?\s*"?(\w+)"?\s*\r?\n([\s\S]*?)\r?\n\s*\1\b/g; let m;
    while ((m = re.exec(text))) {
      if (!/"Statement"/.test(m[2])) continue;
      const off = m.index + m[0].indexOf(m[2]);
      try { visit(parseWithPos(m[2], off), guessTfName(text, m.index)); } catch (e) { /* skip */ }
    }
  }
  return { docs: docs.map((d, i) => ({ ...d, label: d.label || (docs.length > 1 ? `Policy ${i + 1}` : fileName.split(/[\\/]/).pop() || 'Policy') })) };
}
function guessTfName(text, idx) { const m = text.slice(Math.max(0, idx - 400), idx).match(/resource\s+"([^"]+)"\s+"([^"]+)"[^]*$/); return m ? `${m[1]}.${m[2]}` : null; }

// ------------------------------------------------------------------ statements
function statements(docNode) {
  const st = docNode.get('Statement');
  return nodeArr(st).filter((n) => n.type === 'object').map((n, idx) => {
    const p = plain(n);
    return {
      idx, node: n, sid: p.Sid || null, effect: p.Effect, raw: p,
      actions: arr(p.Action), notActions: arr(p.NotAction), resources: arr(p.Resource), notResources: arr(p.NotResource),
      principal: p.Principal, notPrincipal: p.NotPrincipal, condition: p.Condition || null,
      hasAction: p.Action !== undefined, hasNotAction: p.NotAction !== undefined, hasResource: p.Resource !== undefined, hasNotResource: p.NotResource !== undefined
    };
  });
}
function principalList(pr) {
  if (pr === undefined) return [];
  if (pr === '*') return ['*'];
  const out = []; Object.entries(pr || {}).forEach(([k, v]) => arr(v).forEach((x) => out.push(`${k}:${x}`))); return out;
}

// ------------------------------------------------------------------ checks
const PRIV_ESC = [
  { id: 'CreatePolicyVersion', needs: ['iam:CreatePolicyVersion'], detail: 'Can publish a new default version of a managed policy with "*:*".' },
  { id: 'SetDefaultPolicyVersion', needs: ['iam:SetDefaultPolicyVersion'], detail: 'Can roll a policy back to an older, more permissive version.' },
  { id: 'AttachPolicy', needs: ['iam:AttachUserPolicy|iam:AttachRolePolicy|iam:AttachGroupPolicy'], detail: 'Can attach AdministratorAccess to itself.' },
  { id: 'PutInlinePolicy', needs: ['iam:PutUserPolicy|iam:PutRolePolicy|iam:PutGroupPolicy'], detail: 'Can write an inline admin policy on itself.' },
  { id: 'CreateAccessKey', needs: ['iam:CreateAccessKey'], detail: 'Can mint access keys for other (more privileged) users.' },
  { id: 'LoginProfile', needs: ['iam:CreateLoginProfile|iam:UpdateLoginProfile'], detail: 'Can set console passwords for other users.' },
  { id: 'AddUserToGroup', needs: ['iam:AddUserToGroup'], detail: 'Can join an admin group.' },
  { id: 'UpdateAssumeRolePolicy', needs: ['iam:UpdateAssumeRolePolicy', 'sts:AssumeRole'], detail: 'Can rewrite a role trust policy and assume the role.' },
  { id: 'PassRole+Lambda', needs: ['iam:PassRole', 'lambda:CreateFunction', 'lambda:InvokeFunction|lambda:CreateEventSourceMapping'], detail: 'Can run code as any passable role via Lambda.' },
  { id: 'PassRole+EC2', needs: ['iam:PassRole', 'ec2:RunInstances'], detail: 'Can launch an instance profile with a privileged role.' },
  { id: 'PassRole+Glue', needs: ['iam:PassRole', 'glue:CreateJob|glue:CreateDevEndpoint|glue:UpdateJob', 'glue:StartJobRun|glue:CreateDevEndpoint'], detail: 'Can run a Glue job/dev endpoint as a privileged role.' },
  { id: 'PassRole+CloudFormation', needs: ['iam:PassRole', 'cloudformation:CreateStack|cloudformation:UpdateStack'], detail: 'Can deploy a stack that creates admin resources with a passed role.' },
  { id: 'PassRole+SageMaker', needs: ['iam:PassRole', 'sagemaker:CreateNotebookInstance|sagemaker:CreateTrainingJob'], detail: 'Can run notebooks/training as a privileged role.' },
  { id: 'PassRole+EMR', needs: ['iam:PassRole', 'elasticmapreduce:RunJobFlow'], detail: 'Can start an EMR cluster with a privileged instance role.' },
  { id: 'UpdateLambdaCode', needs: ['lambda:UpdateFunctionCode'], detail: 'Can replace the code of an existing (privileged) Lambda function.' },
  { id: 'GlueUpdateDevEndpoint', needs: ['glue:UpdateDevEndpoint'], detail: 'Can add an SSH key to an existing Glue dev endpoint.' }
];
const SENSITIVE = ['kms:Decrypt', 'secretsmanager:GetSecretValue', 'ssm:GetParameter', 'ssm:GetParameters', 'ssm:GetParametersByPath', 's3:GetObject', 'dynamodb:Scan', 'rds-db:connect'];
const DESTRUCTIVE = ['s3:DeleteBucket', 's3:DeleteObject', 'dynamodb:DeleteTable', 'glue:DeleteDatabase', 'glue:DeleteTable', 'rds:DeleteDBInstance', 'ec2:TerminateInstances', 'kms:ScheduleKeyDeletion', 'logs:DeleteLogGroup', 'cloudtrail:StopLogging', 'cloudtrail:DeleteTrail'];
const S3_BUCKET_ACTIONS = /^s3:(ListBucket|ListBucketVersions|ListBucketMultipartUploads|GetBucket\w*|PutBucket\w*|DeleteBucket\w*|GetLifecycleConfiguration|PutLifecycleConfiguration|GetEncryptionConfiguration|PutEncryptionConfiguration|GetReplicationConfiguration)$/i;
const S3_OBJECT_ACTIONS = /^s3:(GetObject\w*|PutObject\w*|DeleteObject\w*|AbortMultipartUpload|ListMultipartUploadParts|RestoreObject)$/i;
const SERVICE_RE = /^[a-z0-9-]+:[A-Za-z0-9*?]+$/;

function allowsAction(stmts, action) {
  const denied = stmts.some((s) => s.effect === 'Deny' && !s.condition && (s.hasAction ? s.actions.some((a) => actionMatch(a, action)) : !s.notActions.some((a) => actionMatch(a, action))) && (s.resources.includes('*') || s.hasNotResource));
  if (denied) return null;
  return stmts.find((s) => s.effect === 'Allow' && (s.hasAction ? s.actions.some((a) => actionMatch(a, action)) : s.hasNotAction && !s.notActions.some((a) => actionMatch(a, action)))) || null;
}

function check(docNode, kind) {
  const F = [];
  const add = (sev, code, title, detail, fix, node, stmt) => F.push({ severity: sev, code, title, detail, fix, start: node ? node.start : docNode.start, end: node ? node.end : docNode.start + 1, stmt: stmt ? stmt.idx : null });
  const ver = docNode.get('Version');
  if (!ver) add('warning', 'IAM009', 'Missing "Version"', 'Without "Version": "2012-10-17", policy variables like ${aws:username} are treated as literal text.', 'Add "Version": "2012-10-17".', docNode.keyNode && docNode.props[0] ? docNode.props[0].keyNode : null);
  else if (ver.value !== '2012-10-17') add('warning', 'IAM009', `Old policy version ${ver.value}`, 'Policy variables are not supported in 2008-10-17.', 'Use "2012-10-17".', ver);
  const stmts = statements(docNode);
  const sids = new Map();
  stmts.forEach((s) => {
    const n = s.node; const nAct = n.get('Action') || n.get('NotAction'); const nRes = n.get('Resource') || n.get('NotResource');
    if (s.sid) { if (sids.has(s.sid)) add('warning', 'IAM013', `Duplicate Sid "${s.sid}"`, 'Statement IDs must be unique within a policy.', 'Rename one of the statements.', n.get('Sid'), s); sids.set(s.sid, true); }
    if (s.effect !== 'Allow' && s.effect !== 'Deny') { add('critical', 'IAM000', `Invalid Effect "${s.effect}"`, 'Effect must be "Allow" or "Deny" (case-sensitive).', 'Fix the Effect value.', n.get('Effect') || n, s); return; }
    if (!s.hasAction && !s.hasNotAction) add('critical', 'IAM000', 'Statement has no Action', 'Every statement needs Action or NotAction.', '', n, s);
    const resourcePolicy = s.principal !== undefined || s.notPrincipal !== undefined;
    if (!s.hasResource && !s.hasNotResource && !resourcePolicy && kind !== 'trust') add('critical', 'IAM000', 'Statement has no Resource', 'Identity policies require Resource or NotResource.', 'Add "Resource".', n, s);
    s.actions.concat(s.notActions).forEach((a, i) => {
      if (a !== '*' && !SERVICE_RE.test(a)) add('warning', 'IAM012', `Malformed action "${a}"`, 'Actions must look like "service:ActionName".', 'Check spelling and the service prefix.', nodeArr(nAct)[i] || nAct, s);
    });
    if (s.effect !== 'Allow') return;
    const allRes = s.resources.includes('*');
    if (s.actions.includes('*') && allRes) add('critical', 'IAM001', 'Full administrator access ("*" on "*")', 'This statement grants every action on every resource.', 'Scope actions to the services and resources the workload needs.', n, s);
    else if (s.actions.includes('*')) add('critical', 'IAM001', 'All actions allowed ("Action": "*")', `Every action on ${s.resources.join(', ')}.`, 'List the specific actions required.', nAct, s);
    s.actions.forEach((a, i) => {
      if (/^[a-z0-9-]+:\*$/.test(a)) add(allRes ? 'serious' : 'warning', 'IAM002', `Service-wide wildcard "${a}"`, `Grants every ${a.split(':')[0]} action${allRes ? ' on all resources' : ''}, including destructive and permission-changing ones.`, 'Replace with the specific actions used (Access Advisor shows last-used actions).', nodeArr(nAct)[i], s);
    });
    if (s.hasNotAction) add('serious', 'IAM005', 'Allow with NotAction', `Allows every action in every service except ${s.notActions.join(', ')}, including services launched in the future.`, 'Use an explicit Action allow-list.', n.get('NotAction'), s);
    if (s.hasNotResource) add('warning', 'IAM006', 'Allow with NotResource', 'Allows access to every resource except those listed, including new resources.', 'Use an explicit Resource list.', n.get('NotResource'), s);
    const writeish = s.actions.filter((a) => a !== '*' && !/:\*$/.test(a) && levelOf(a).some((l) => l === 'Write' || l === 'Permissions'));
    if (allRes && writeish.length && !s.actions.includes('*')) add('warning', 'IAM003', `Write/permission actions on "Resource": "*"`, `${writeish.slice(0, 6).join(', ')}${writeish.length > 6 ? '…' : ''} can modify any resource in the account.`, 'Restrict Resource to specific ARNs (use ${aws:PrincipalTag} or naming prefixes).', nRes, s);
    const sens = SENSITIVE.filter((x) => s.actions.some((a) => actionMatch(a, x)));
    if (allRes && sens.length && !s.condition) add('serious', 'IAM010', 'Sensitive data access on all resources', `${sens.join(', ')} on "*" exposes every secret/key/object in the account.`, 'Scope to specific key, secret, parameter or bucket ARNs.', nRes, s);
    const destr = DESTRUCTIVE.filter((x) => s.actions.some((a) => a !== '*' && actionMatch(a, x)));
    if (destr.length && (allRes || s.resources.some((r) => /^arn:aws:s3:::\*$/.test(r)))) add('warning', 'IAM011', 'Destructive actions without resource scoping', `${destr.join(', ')} on all resources.`, 'Scope to specific resources and consider an explicit Deny guard-rail.', nAct, s);
    if (s.actions.some((a) => actionMatch(a, 'iam:PassRole')) && allRes) add('serious', 'IAM004', 'iam:PassRole on "*"', 'The principal can pass any role (including admin roles) to services such as EC2, Lambda or Glue.', 'Restrict Resource to specific role ARNs and add an iam:PassedToService condition.', nRes, s);
    // S3 ARN shape mismatches
    const s3res = s.resources.filter((r) => /^arn:aws[\w-]*:s3:::/.test(r));
    if (s3res.length) {
      const bucketArns = s3res.filter((r) => !r.slice(13).includes('/') && r !== 'arn:aws:s3:::*');
      const objectArns = s3res.filter((r) => r.slice(13).includes('/'));
      const bucketActs = s.actions.filter((a) => S3_BUCKET_ACTIONS.test(a));
      const objActs = s.actions.filter((a) => S3_OBJECT_ACTIONS.test(a));
      if (bucketActs.length && !bucketArns.length && objectArns.length) add('serious', 'IAM008', 'S3 bucket actions on object ARNs', `${bucketActs.join(', ')} apply to the bucket ARN (arn:aws:s3:::bucket), but only object ARNs (…/*) are listed, so these actions never match.`, `Add the bucket ARN, e.g. "${objectArns[0].replace(/\/.*$/, '')}".`, nRes, s);
      if (objActs.length && !objectArns.length && bucketArns.length) add('serious', 'IAM008', 'S3 object actions on bucket ARNs', `${objActs.join(', ')} apply to objects (arn:aws:s3:::bucket/*), but only bucket ARNs are listed, so these actions never match.`, `Add "${bucketArns[0]}/*".`, nRes, s);
      if (s3res.includes('arn:aws:s3:::*') || s3res.includes('arn:aws:s3:::*/*')) add('warning', 'IAM015', 'All S3 buckets in scope', 'arn:aws:s3:::* covers every bucket the account can reach.', 'List the specific buckets/prefixes.', nRes, s);
    }
    // resource / trust policy principals
    const prins = principalList(s.principal);
    if (prins.includes('*') || prins.includes('AWS:*')) {
      if (!s.condition) add('critical', 'IAM007', 'Public principal ("Principal": "*")', 'Anyone, including anonymous users, matches this statement.', 'Restrict Principal to specific accounts/roles or add aws:SourceAccount / aws:PrincipalOrgID conditions.', n.get('Principal'), s);
      else add('info', 'IAM007', 'Wildcard principal with conditions', `Access depends on the conditions: ${Object.keys(s.condition).join(', ')}.`, 'Confirm the conditions cannot be satisfied by outsiders.', n.get('Principal'), s);
    }
    const accounts = prins.filter((p) => /^AWS:(arn:aws:iam::\d{12}:|\d{12}$)/.test(p));
    if (accounts.length && s.actions.some((a) => actionMatch(a, 'sts:AssumeRole')) && !(s.condition && JSON.stringify(s.condition).includes('sts:ExternalId'))) add('serious', 'IAM014', 'Cross-account AssumeRole without ExternalId', `Accounts ${[...new Set(accounts.map((a) => a.match(/\d{12}/)[0]))].join(', ')} can assume this role without an sts:ExternalId condition (confused-deputy risk).`, 'Add "Condition": {"StringEquals": {"sts:ExternalId": "<id>"}} for third-party access.', n.get('Principal'), s);
    if (prins.some((p) => p.startsWith('Federated:')) && !s.condition) add('critical', 'IAM016', 'Federated trust without conditions', 'Any identity from this provider (e.g. any GitHub repository via OIDC) can assume the role.', 'Add aud/sub conditions (e.g. token.actions.githubusercontent.com:sub).', n.get('Principal'), s);
  });
  // privilege escalation combinations (identity policies)
  const paths = [];
  PRIV_ESC.forEach((p) => {
    const via = p.needs.map((group) => { for (const a of group.split('|')) { const st = allowsAction(stmts, a); if (st) return { action: a, stmt: st }; } return null; });
    if (via.every(Boolean)) paths.push({ ...p, via: via.map((v) => ({ action: v.action, stmt: v.stmt.idx, sid: v.stmt.sid })) });
  });
  const isAdmin = F.some((f) => f.code === 'IAM001');
  if (paths.length && !isAdmin) {
    paths.forEach((p) => { const st = stmts[p.via[0].stmt]; add('critical', 'IAM004', `Privilege escalation: ${p.id}`, `${p.detail} Allowed via ${p.via.map((v) => v.action).join(' + ')}.`, 'Remove the action(s) or restrict Resource to non-privileged targets with conditions.', st.node.get('Action') || st.node, st); });
  }
  // S3 bucket policy: TLS
  if (kind === 'resource' && stmts.some((s) => s.resources.some((r) => /^arn:aws[\w-]*:s3:::/.test(r))) && !stmts.some((s) => s.effect === 'Deny' && JSON.stringify(s.condition || {}).includes('aws:SecureTransport'))) add('info', 'IAM017', 'Bucket policy does not enforce TLS', 'Requests over plain HTTP are not explicitly denied.', 'Add a Deny statement with "Bool": {"aws:SecureTransport": "false"}.', null);
  return { statements: stmts, findings: F, escalation: isAdmin ? [{ id: 'Administrator', detail: 'Already has full access', via: [] }] : paths };
}

function kindOf(docNode, label) {
  const stmts = plain(docNode.get('Statement'));
  const list = arr(stmts);
  if (label === 'AssumeRolePolicyDocument' || list.some((s) => s && arr(s.Action).some((a) => /^sts:AssumeRole/.test(a)) && s.Principal)) return 'trust';
  if (list.some((s) => s && (s.Principal || s.NotPrincipal))) return 'resource';
  return 'identity';
}

function matrix(stmts) {
  const m = {}; // service -> level -> 'full'|'limited'
  stmts.filter((s) => s.effect === 'Allow').forEach((s) => {
    const scope = s.resources.includes('*') || s.hasNotResource ? 'all' : 'scoped';
    const acts = s.hasNotAction ? ['*'] : s.actions;
    acts.forEach((a) => {
      const svc = a === '*' ? '*' : a.split(':')[0];
      levelOf(a === '*' ? '*:*' : a).forEach((l) => { m[svc] = m[svc] || {}; const cur = m[svc][l]; m[svc][l] = cur === 'all' || scope === 'all' ? 'all' : 'scoped'; });
    });
  });
  return m;
}

const WEIGHT = { critical: 30, serious: 12, warning: 5, info: 1 };
function scoreOf(findings) { return Math.max(0, 100 - findings.reduce((a, f) => a + (WEIGHT[f.severity] || 0), 0)); }

/** Analyze all policies in a file. */
function analyze(text, fileName) {
  const ex = extract(text, fileName);
  const policies = ex.docs.map((d) => {
    const kind = kindOf(d.node, d.label);
    const r = check(d.node, kind);
    return { label: d.label, kind, start: d.node.start, end: d.node.end, statements: r.statements.map(slimStmt), findings: r.findings, escalation: r.escalation, matrix: matrix(r.statements), score: scoreOf(r.findings), document: plain(d.node) };
  });
  return { policies, error: ex.error || null };
}
function slimStmt(s) { return { idx: s.idx, sid: s.sid, effect: s.effect, actions: s.actions, notActions: s.notActions, resources: s.resources, notResources: s.notResources, principals: principalList(s.principal), condition: s.condition, start: s.node.start, end: s.node.end }; }

/**
 * Simulate a request against policy documents (identity-based evaluation logic):
 * explicit Deny > Allow > implicit deny. Conditions are reported, not evaluated.
 */
function simulate(documents, action, resource) {
  const trace = []; let allow = null; let deny = null;
  documents.forEach((doc, di) => arr(doc.Statement).forEach((s, si) => {
    if (!s) return;
    const aOk = s.Action !== undefined ? arr(s.Action).some((a) => actionMatch(a, action)) : !arr(s.NotAction).some((a) => actionMatch(a, action));
    const rOk = s.Resource !== undefined ? arr(s.Resource).some((r) => resourceMatch(r, resource || '*')) || !resource : s.NotResource !== undefined ? !arr(s.NotResource).some((r) => resourceMatch(r, resource)) : true;
    const m = aOk && rOk;
    const entry = { policy: di, stmt: si, sid: s.Sid || null, effect: s.Effect, actionMatch: aOk, resourceMatch: rOk, conditional: !!s.Condition, matched: m };
    trace.push(entry);
    if (m && s.Effect === 'Deny' && !deny) deny = entry;
    if (m && s.Effect === 'Allow' && !allow) allow = entry;
  }));
  const decision = deny ? (deny.conditional ? 'conditional-deny' : 'explicitDeny') : allow ? (allow.conditional ? 'conditional-allow' : 'allowed') : 'implicitDeny';
  return { decision, by: deny || allow || null, trace };
}

module.exports = { analyze, simulate, extract, levelOf, actionMatch, resourceMatch, LEVELS, scoreOf };
