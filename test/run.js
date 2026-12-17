'use strict';
const fs = require('fs');
const path = require('path');
const { test, run, assert } = require('./harness');
const { analyze, simulate, levelOf } = require('../lib/policy');
const S = (f) => fs.readFileSync(path.join(__dirname, '..', 'samples', f), 'utf8');
const codes = (p) => p.findings.map((f) => f.code);

test('data engineer role: escalation, S3 mismatch, secrets, wildcards', () => {
  const r = analyze(S('data-engineer-role-policy.json'), 'role.json');
  assert.strictEqual(r.policies.length, 1);
  const p = r.policies[0];
  assert.strictEqual(p.kind, 'identity');
  assert.ok(p.escalation.some((e) => e.id === 'PassRole+Glue'), JSON.stringify(p.escalation));
  const titles = p.findings.map((f) => f.title).join('\n');
  assert.ok(/S3 bucket actions on object ARNs/.test(titles));
  assert.ok(/S3 object actions on bucket ARNs/.test(titles));
  assert.ok(/iam:PassRole on "\*"/.test(titles));
  assert.ok(/Sensitive data access/.test(titles));
  assert.ok(/Service-wide wildcard "athena:\*"/.test(titles));
  assert.ok(p.score < 30);
  assert.strictEqual(p.matrix.iam.Permissions, 'all');
  assert.strictEqual(p.matrix.s3.Read, 'scoped');
  const f = p.findings.find((x) => x.code === 'IAM008');
  assert.ok(S('data-engineer-role-policy.json').slice(f.start, f.end).includes('acme-raw-zone'));
});

test('bucket policy: public principal, cross-account, TLS', () => {
  const p = analyze(S('reports-bucket-policy.json')).policies[0];
  assert.strictEqual(p.kind, 'resource');
  assert.ok(codes(p).includes('IAM007'));
  assert.ok(codes(p).includes('IAM017'));
});

test('trust policy: OIDC without conditions and missing ExternalId', () => {
  const p = analyze(S('deploy-role-trust-policy.json')).policies[0];
  assert.strictEqual(p.kind, 'trust');
  assert.ok(codes(p).includes('IAM016'));
  assert.ok(codes(p).includes('IAM014'));
  assert.ok(!codes(p).includes('IAM000'), 'trust policies need no Resource');
});

test('terraform heredocs with offsets', () => {
  const text = S('iam_policies.tf');
  const r = analyze(text, 'iam_policies.tf');
  assert.strictEqual(r.policies.length, 2);
  assert.strictEqual(r.policies[0].label, 'aws_iam_policy.analytics_least_privilege');
  assert.ok(r.policies[0].score >= 90, JSON.stringify(r.policies[0].findings));
  const bg = r.policies[1];
  assert.ok(codes(bg).includes('IAM005'));
  assert.ok(bg.findings.some((f) => /CreatePolicyVersion/.test(f.title)));
  assert.strictEqual(text.slice(bg.start, bg.start + 1), '{');
});

test('simulator: explicit deny, allow, implicit deny, wildcards', () => {
  const docs = [{ Version: '2012-10-17', Statement: [
    { Effect: 'Allow', Action: 's3:Get*', Resource: 'arn:aws:s3:::bucket/*' },
    { Effect: 'Deny', Action: 's3:GetObject', Resource: 'arn:aws:s3:::bucket/secret/*' }] }];
  assert.strictEqual(simulate(docs, 's3:GetObject', 'arn:aws:s3:::bucket/data/a.csv').decision, 'allowed');
  assert.strictEqual(simulate(docs, 's3:getobject', 'arn:aws:s3:::bucket/secret/x').decision, 'explicitDeny');
  assert.strictEqual(simulate(docs, 's3:PutObject', 'arn:aws:s3:::bucket/a').decision, 'implicitDeny');
  assert.strictEqual(simulate(docs, 's3:GetObject', 'arn:aws:s3:::other/a').decision, 'implicitDeny');
});

test('access levels and parse errors', () => {
  assert.deepStrictEqual(levelOf('s3:ListBucket'), ['List']);
  assert.deepStrictEqual(levelOf('s3:GetObject'), ['Read']);
  assert.deepStrictEqual(levelOf('iam:PassRole'), ['Permissions']);
  assert.deepStrictEqual(levelOf('s3:PutBucketPolicy'), ['Permissions']);
  assert.deepStrictEqual(levelOf('ec2:CreateTags'), ['Write']);
  assert.deepStrictEqual(levelOf('ec2:TagResource'), ['Tagging']);
  const r = analyze('{ "Version": "2012-10-17", "Statement": [ { "Effect": "Allow", } ', 'x.json');
  assert.ok(r.error && r.error.message);
});

run();
