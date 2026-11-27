'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseSalesforceSfdxConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/salesforcesfdx');
const { SalesforceSfdxViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleSfdx = fs.readFileSync(path.join(__dirname, '..', 'samples', 'sfdx-project.json'), 'utf8');
const samplePerm = fs.readFileSync(path.join(__dirname, '..', 'samples', 'AdminAccess.permissionset-meta.xml'), 'utf8');

describe('Salesforce SFDX Config Audit parser and hygiene checks', () => {
  it('parses sample sfdx-project.json with settings, packageDirectories and packageAliases', () => {
    const parsed = parseSalesforceSfdxConfig(sampleSfdx, 'sfdx-project.json');
    assert.equal(parsed.meta.format, 'SFDX Project JSON');
    assert.equal(parsed.meta.apiVersion, '52.0');
    assert.equal(parsed.stats.pathCount, 2);
    assert.equal(parsed.stats.overrideCount, 2);
    assert.ok(parsed.stats.findingErrors >= 1);
    assert.ok(parsed.stats.findingWarnings >= 2);
  });

  it('flags insecure login URL, legacy API version and missing default packageDirectory', () => {
    const parsed = parseSalesforceSfdxConfig(sampleSfdx, 'sfdx-project.json');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('sfdx-insecure-login-url'));
    assert.ok(rules.has('sfdx-legacy-api-version'));
    assert.ok(rules.has('sfdx-missing-default-pkg'));
  });

  it('parses PermissionSet XML and flags ModifyAllData, AuthorApex and object modifyAllRecords', () => {
    const parsed = parseSalesforceSfdxConfig(samplePerm, 'AdminAccess.permissionset-meta.xml');
    assert.equal(parsed.meta.format, 'PermissionSet XML');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('sfdx-overprivileged-perm'));
    assert.ok(rules.has('sfdx-object-modify-all'));
    assert.equal(parsed.stats.findingErrors, 3);
  });

  it('parses package.xml and flags wildcard sensitive types and legacy API version', () => {
    const pkg = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<Package xmlns="http://soap.sforce.com/2006/04/metadata">',
      '  <types><members>*</members><name>Profile</name></types>',
      '  <version>48.0</version>',
      '</Package>',
    ].join('\n');
    const parsed = parseSalesforceSfdxConfig(pkg, 'package.xml');
    assert.equal(parsed.meta.format, 'Metadata package.xml');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('sfdx-wildcard-manifest'));
    assert.ok(rules.has('sfdx-legacy-api-version'));
  });

  it('reports zero findings on clean sfdx-project.json', () => {
    const clean = JSON.stringify({
      name: 'clean-app',
      sfdcLoginUrl: 'https://login.salesforce.com',
      sourceApiVersion: '62.0',
      packageDirectories: [{ path: 'force-app', default: true }],
    });
    const parsed = parseSalesforceSfdxConfig(clean, 'sfdx-project.json');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
  });

  it('supports view model filtering, pagination and detail lookup', () => {
    const parsed = parseSalesforceSfdxConfig(sampleSfdx, 'sfdx-project.json');
    const vm = new SalesforceSfdxViewModel(parsed, 'sfdx-project.json', sampleSfdx.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings' });
    assert.ok(fCount > 0 && fCount < vm.totalCount());
    const tCount = vm.setFilter({ text: 'sfdcLoginUrl' });
    assert.equal(tCount, 1);
    const d = vm.detail(0);
    assert.ok(d && d.name);
  });

  it('generates audit, diff, inventory markdown and csv reports', () => {
    const p1 = parseSalesforceSfdxConfig(sampleSfdx, 'sfdx-project.json');
    const p2 = parseSalesforceSfdxConfig(samplePerm, 'AdminAccess.permissionset-meta.xml');
    const audit = buildAuditMarkdown([{ fileName: 'sfdx-project.json', parsed: p1 }]);
    assert.match(audit, /Salesforce SFDX & Metadata Hygiene Audit/);
    assert.match(audit, /sfdx-insecure-login-url/);
    const diff = buildDiffMarkdown('sfdx-project.json', p1, 'AdminAccess.permissionset-meta.xml', p2);
    assert.match(diff, /Salesforce SFDX Config Diff/);
    const invMd = buildInventoryMarkdown(p1, 'sfdx-project.json');
    assert.match(invMd, /Salesforce SFDX Config Inventory/);
    const invCsv = buildInventoryCsv(p1);
    assert.match(invCsv, /^name,scope,kind,value,security,risk,line/m);
  });

  it('builds strict CSP editor HTML', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'a.js', styleUri: 'a.css', title: 'sfdx-project.json', nonce: 'abc123' });
    assert.match(html, /default-src 'none'/);
    assert.match(html, /script-src 'nonce-abc123'/);
    assert.match(csp('vscode-webview://x', 'n1'), /style-src vscode-webview:\/\/x 'nonce-n1'/);
  });
});
