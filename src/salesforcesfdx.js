'use strict';
// Offline static parser and hygiene auditor for Salesforce SFDX and metadata files:
// sfdx-project.json, project-scratch-def.json, package.xml, *.permissionset-meta.xml, *.profile-meta.xml, *.cls-meta.xml, *.trigger-meta.xml.

const OVERPRIVILEGED_PERMS = new Set([
  'ModifyAllData',
  'ViewAllData',
  'AuthorApex',
  'ManageUsers',
  'CustomizeApplication',
  'ManageProfilesPermissionsets',
  'ManageEncryptionKeys',
  'ResetPasswords',
]);

const SENSITIVE_WILDCARD_TYPES = new Set([
  'Profile',
  'PermissionSet',
  'ApexClass',
  'ApexTrigger',
  'CustomObject',
  'ConnectedApp',
  'NamedCredential',
]);

function stripJsonComments(text) {
  let out = '';
  let inStr = false;
  let quote = '';
  let esc = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const next = text[i + 1];
    if (inStr) {
      out += ch;
      if (esc) { esc = false; }
      else if (ch === '\\') { esc = true; }
      else if (ch === quote) { inStr = false; }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inStr = true;
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i += 1;
      out += '\n';
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] === '\n') out += '\n';
        i += 1;
      }
      i += 1;
      continue;
    }
    out += ch;
  }
  return out.replace(/,\s*([}\]])/g, '$1');
}

function findLine(lines, token) {
  if (!token) return 1;
  const needle = String(token);
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return 1;
}

function detectFormat(fileName, text) {
  const base = String(fileName || '').toLowerCase();
  if (base === 'sfdx-project.json') return 'SFDX Project JSON';
  if (base === 'project-scratch-def.json') return 'Scratch Org Def JSON';
  if (base === 'package.xml') return 'Metadata package.xml';
  if (base.endsWith('.permissionset-meta.xml')) return 'PermissionSet XML';
  if (base.endsWith('.profile-meta.xml')) return 'Profile XML';
  if (base.endsWith('.cls-meta.xml') || base.endsWith('.trigger-meta.xml')) return 'Apex Metadata XML';
  if (base.endsWith('.json') || text.trim().startsWith('{')) return 'SFDX Project JSON';
  if (/<PermissionSet\b/i.test(text)) return 'PermissionSet XML';
  if (/<Profile\b/i.test(text)) return 'Profile XML';
  if (/<Package\b/i.test(text)) return 'Metadata package.xml';
  return 'Apex Metadata XML';
}

function extractTag(block, tag) {
  const m = block.match(new RegExp(`<${tag}>([\\s\\S]*?)<\\/${tag}>`, 'i'));
  return m ? m[1].trim() : '';
}

function extractBlocks(text, tag) {
  const re = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'gi');
  const out = [];
  let m;
  while ((m = re.exec(text)) !== null) {
    out.push(m[1]);
  }
  return out;
}

function checkApiVersion(verStr, target, line, pushFinding) {
  const v = parseFloat(verStr);
  if (Number.isNaN(v)) return;
  if (v < 50.0) {
    pushFinding('error', 'API Version', 'sfdx-legacy-api-version', target, `API version ${verStr} is severely outdated (< 50.0) and risks retired runtime/TLS/ICU incompatibilities.`, line);
  } else if (v < 58.0) {
    pushFinding('warning', 'API Version', 'sfdx-legacy-api-version', target, `API version ${verStr} is behind modern Salesforce releases (< 58.0).`, line);
  }
}

function parseSfdxProject(text, lines) {
  const cleaned = stripJsonComments(text);
  let data;
  try { data = JSON.parse(cleaned); } catch (e) { throw new Error(`Invalid JSON in sfdx-project.json: ${e.message}`); }
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('sfdx-project.json root must be a JSON object.');

  const meta = {
    format: 'SFDX Project JSON',
    apiVersion: String(data.sourceApiVersion || 'unset'),
    namespace: String(data.namespace || 'none'),
    loginUrl: String(data.sfdcLoginUrl || 'https://login.salesforce.com'),
  };

  const rules = [];
  const overrides = [];
  const paths = [];
  const findings = [];
  const rows = [];
  const pushFinding = (severity, category, rule, target, message, line) => {
    findings.push({ severity, category, rule, target, message, line: line || 1 });
  };

  if (data.sourceApiVersion) {
    checkApiVersion(String(data.sourceApiVersion), 'sourceApiVersion', findLine(lines, '"sourceApiVersion"'), pushFinding);
  }
  if (typeof data.sfdcLoginUrl === 'string' && /^http:\/\//i.test(data.sfdcLoginUrl)) {
    pushFinding('error', 'Security', 'sfdx-insecure-login-url', 'sfdcLoginUrl', `sfdcLoginUrl uses insecure http:// (${data.sfdcLoginUrl}); require https://.`, findLine(lines, '"sfdcLoginUrl"'));
  }

  const pkgDirs = Array.isArray(data.packageDirectories) ? data.packageDirectories : [];
  if (pkgDirs.length > 0 && !pkgDirs.some((d) => d && d.default === true)) {
    pushFinding('warning', 'Structure', 'sfdx-missing-default-pkg', 'packageDirectories', 'No entry in packageDirectories has "default": true.', findLine(lines, '"packageDirectories"'));
  }

  const addRow = (obj) => {
    const itemFindings = findings.filter((f) => f.target === obj.name || f.target === obj.matchKey);
    const errorCount = itemFindings.filter((f) => f.severity === 'error').length;
    const warningCount = itemFindings.filter((f) => f.severity === 'warning').length;
    rows.push({
      index: rows.length,
      line: obj.line || 1,
      name: obj.name,
      scope: obj.scope,
      kind: obj.kind,
      value: obj.value,
      security: obj.security || 'ok',
      badge: obj.badge || obj.kind,
      risk: errorCount ? `${errorCount} error(s)` : (warningCount ? `${warningCount} warning(s)` : 'clean'),
      errorCount,
      warningCount,
      raw: obj.raw || `${obj.name}: ${obj.value}`,
      findings: itemFindings,
      attrs: obj.attrs || [{ key: 'Scope', value: obj.scope }, { key: 'Value', value: obj.value }],
    });
  };

  for (const key of ['name', 'namespace', 'sfdcLoginUrl', 'sourceApiVersion']) {
    if (data[key] !== undefined) {
      const val = String(data[key]);
      const ln = findLine(lines, `"${key}"`);
      rules.push({ name: key, scope: 'project', value: val, status: findings.some((f) => f.target === key) ? 'flagged' : 'active', line: ln });
      addRow({
        name: key, scope: 'project', kind: 'setting', value: val,
        security: findings.some((f) => f.target === key) ? 'review' : 'config',
        badge: 'setting', line: ln, raw: `"${key}": ${JSON.stringify(data[key])}`,
        attrs: [{ key: 'Setting', value: key }, { key: 'Value', value: val }, { key: 'Line', value: String(ln) }],
      });
    }
  }

  for (let i = 0; i < pkgDirs.length; i += 1) {
    const dir = pkgDirs[i] || {};
    const p = String(dir.path || `pkg[${i}]`);
    const ln = findLine(lines, p);
    const detail = `${dir.default ? 'default' : 'secondary'}${dir.package ? ` · ${dir.package}` : ''}${dir.versionNumber ? ` (${dir.versionNumber})` : ''}`;
    paths.push({ kind: 'packageDirectory', pattern: p, line: ln });
    addRow({
      name: p, matchKey: i === 0 ? 'packageDirectories' : undefined,
      scope: 'packageDirectories', kind: 'path', value: detail,
      security: dir.default ? 'default' : 'package', badge: 'pkgDir', line: ln,
      raw: JSON.stringify(dir, null, 2),
      attrs: [
        { key: 'Path', value: p },
        { key: 'Default', value: String(!!dir.default) },
        { key: 'Package', value: String(dir.package || 'unmanaged') },
        { key: 'Version', value: String(dir.versionNumber || 'n/a') },
      ],
    });
  }

  const aliases = data.packageAliases && typeof data.packageAliases === 'object' ? Object.entries(data.packageAliases) : [];
  for (const [k, v] of aliases) {
    const ln = findLine(lines, k);
    overrides.push({ target: k, kind: 'packageAlias', detail: String(v), line: ln });
    addRow({
      name: k, scope: 'packageAliases', kind: 'override', value: String(v),
      security: 'alias', badge: 'alias', line: ln, raw: `"${k}": "${v}"`,
      attrs: [{ key: 'Alias', value: k }, { key: 'Package ID', value: String(v) }, { key: 'Line', value: String(ln) }],
    });
  }

  return { meta, rules, overrides, paths, findings, rows };
}

function parseScratchDef(text, lines) {
  const cleaned = stripJsonComments(text);
  let data;
  try { data = JSON.parse(cleaned); } catch (e) { throw new Error(`Invalid JSON in project-scratch-def.json: ${e.message}`); }
  const meta = {
    format: 'Scratch Org Def JSON',
    apiVersion: String(data.release || 'current'),
    namespace: String(data.edition || 'Developer'),
    loginUrl: String(data.orgName || 'scratch-org'),
  };
  const rules = [];
  const overrides = [];
  const paths = [];
  const findings = [];
  const rows = [];
  const pushFinding = (severity, category, rule, target, message, line) => {
    findings.push({ severity, category, rule, target, message, line: line || 1 });
  };

  if (data.hasSampleData === true) {
    pushFinding('warning', 'Hygiene', 'sfdx-scratch-weak-security', 'hasSampleData', 'hasSampleData is true; avoid seeding sample data in CI verification scratch orgs.', findLine(lines, '"hasSampleData"'));
  }
  const sec = (data.settings && data.settings.securitySettings && data.settings.securitySettings.sessionSettings) || {};
  if (sec.enableClickjackCreateUpdatePage === false || sec.enableCSRFOnGet === false) {
    pushFinding('warning', 'Security', 'sfdx-scratch-weak-security', 'sessionSettings', 'Scratch org disables Clickjack or CSRF protection in sessionSettings.', findLine(lines, 'sessionSettings'));
  }

  for (const feat of (Array.isArray(data.features) ? data.features : [])) {
    const ln = findLine(lines, String(feat));
    overrides.push({ target: String(feat), kind: 'feature', detail: 'scratch org feature', line: ln });
    rows.push({
      index: rows.length, line: ln, name: String(feat), scope: 'features', kind: 'override',
      value: 'enabled', security: 'feature', badge: 'feature', risk: 'clean', errorCount: 0, warningCount: 0,
      raw: `"${feat}"`, findings: [], attrs: [{ key: 'Feature', value: String(feat) }, { key: 'Line', value: String(ln) }],
    });
  }
  for (const key of ['orgName', 'edition', 'hasSampleData', 'release']) {
    if (data[key] !== undefined) {
      const ln = findLine(lines, `"${key}"`);
      const f = findings.filter((x) => x.target === key);
      rules.push({ name: key, scope: 'scratch', value: String(data[key]), status: f.length ? 'flagged' : 'active', line: ln });
      rows.push({
        index: rows.length, line: ln, name: key, scope: 'scratch', kind: 'setting',
        value: String(data[key]), security: f.length ? 'review' : 'config', badge: 'setting',
        risk: f.length ? `${f.length} finding(s)` : 'clean',
        errorCount: f.filter((x) => x.severity === 'error').length,
        warningCount: f.filter((x) => x.severity === 'warning').length,
        raw: `"${key}": ${JSON.stringify(data[key])}`, findings: f,
        attrs: [{ key: 'Setting', value: key }, { key: 'Value', value: String(data[key]) }],
      });
    }
  }
  return { meta, rules, overrides, paths, findings, rows };
}

function parsePackageXml(text, lines) {
  const version = extractTag(text, 'version') || 'unset';
  const meta = { format: 'Metadata package.xml', apiVersion: version, namespace: 'manifest', loginUrl: 'n/a' };
  const rules = [];
  const overrides = [];
  const paths = [];
  const findings = [];
  const rows = [];
  const pushFinding = (severity, category, rule, target, message, line) => {
    findings.push({ severity, category, rule, target, message, line: line || 1 });
  };

  if (version !== 'unset') {
    checkApiVersion(version, 'version', findLine(lines, '<version>'), pushFinding);
  }

  const typeBlocks = extractBlocks(text, 'types');
  for (const blk of typeBlocks) {
    const typeName = extractTag(blk, 'name') || 'UnknownType';
    const members = extractBlocks(blk, 'members').map((m) => m.trim());
    const ln = findLine(lines, `<name>${typeName}</name>`);
    const hasWildcard = members.includes('*');
    if (hasWildcard && SENSITIVE_WILDCARD_TYPES.has(typeName)) {
      pushFinding('warning', 'Manifest', 'sfdx-wildcard-manifest', typeName, `package.xml uses wildcard (*) for sensitive metadata type ${typeName}; list explicit members for predictable deployments.`, ln);
    }
    const f = findings.filter((x) => x.target === typeName);
    rules.push({ name: typeName, scope: 'types', value: members.join(', '), status: f.length ? 'flagged' : 'active', line: ln });
    rows.push({
      index: rows.length, line: ln, name: typeName, scope: 'types', kind: 'rule',
      value: `${members.length} member(s): ${members.slice(0, 3).join(', ')}`,
      security: hasWildcard ? 'wildcard' : 'explicit', badge: 'type',
      risk: f.length ? `${f.length} finding(s)` : 'clean',
      errorCount: f.filter((x) => x.severity === 'error').length,
      warningCount: f.filter((x) => x.severity === 'warning').length,
      raw: `<types>\n  ${members.map((m) => `<members>${m}</members>`).join('\n  ')}\n  <name>${typeName}</name>\n</types>`,
      findings: f,
      attrs: [{ key: 'Metadata Type', value: typeName }, { key: 'Members', value: members.join(', ') }, { key: 'Line', value: String(ln) }],
    });
  }
  return { meta, rules, overrides, paths, findings, rows };
}

function parsePermissionOrProfileXml(text, lines, format) {
  const label = extractTag(text, 'label') || 'unnamed';
  const meta = { format, apiVersion: 'metadata', namespace: label, loginUrl: 'n/a' };
  const rules = [];
  const overrides = [];
  const paths = [];
  const findings = [];
  const rows = [];
  const pushFinding = (severity, category, rule, target, message, line) => {
    findings.push({ severity, category, rule, target, message, line: line || 1 });
  };

  for (const blk of extractBlocks(text, 'userPermissions')) {
    const name = extractTag(blk, 'name');
    const enabled = extractTag(blk, 'enabled').toLowerCase() === 'true';
    const ln = findLine(lines, `<name>${name}</name>`);
    if (enabled && OVERPRIVILEGED_PERMS.has(name)) {
      pushFinding('error', 'Least Privilege', 'sfdx-overprivileged-perm', name, `Over-privileged user permission ${name} is enabled in ${format}.`, ln);
    }
    const f = findings.filter((x) => x.target === name);
    rules.push({ name, scope: 'userPermissions', value: String(enabled), status: f.length ? 'flagged' : (enabled ? 'active' : 'disabled'), line: ln });
    rows.push({
      index: rows.length, line: ln, name, scope: 'userPermissions', kind: 'rule',
      value: enabled ? 'enabled' : 'disabled', security: f.length ? 'high-risk' : (enabled ? 'granted' : 'off'),
      badge: 'userPerm', risk: f.length ? `${f.length} error(s)` : 'clean',
      errorCount: f.filter((x) => x.severity === 'error').length,
      warningCount: f.filter((x) => x.severity === 'warning').length,
      raw: `<userPermissions><name>${name}</name><enabled>${enabled}</enabled></userPermissions>`,
      findings: f,
      attrs: [{ key: 'Permission', value: name }, { key: 'Enabled', value: String(enabled) }, { key: 'Line', value: String(ln) }],
    });
  }

  for (const blk of extractBlocks(text, 'objectPermissions')) {
    const obj = extractTag(blk, 'object') || 'UnknownObject';
    const modAll = extractTag(blk, 'modifyAllRecords').toLowerCase() === 'true';
    const viewAll = extractTag(blk, 'viewAllRecords').toLowerCase() === 'true';
    const crud = [
      extractTag(blk, 'allowCreate').toLowerCase() === 'true' ? 'C' : '',
      extractTag(blk, 'allowRead').toLowerCase() === 'true' ? 'R' : '',
      extractTag(blk, 'allowEdit').toLowerCase() === 'true' ? 'U' : '',
      extractTag(blk, 'allowDelete').toLowerCase() === 'true' ? 'D' : '',
    ].filter(Boolean).join('') || 'none';
    const ln = findLine(lines, `<object>${obj}</object>`);
    if (modAll || viewAll) {
      pushFinding('error', 'Object Access', 'sfdx-object-modify-all', obj, `Object ${obj} grants ${modAll ? 'modifyAllRecords' : 'viewAllRecords'} bypassing sharing rules.`, ln);
    }
    const f = findings.filter((x) => x.target === obj);
    const val = `${crud}${modAll ? ' + ModifyAll' : (viewAll ? ' + ViewAll' : '')}`;
    overrides.push({ target: obj, kind: 'objectPermission', detail: val, line: ln });
    rows.push({
      index: rows.length, line: ln, name: obj, scope: 'objectPermissions', kind: 'override',
      value: val, security: f.length ? 'bypass-sharing' : 'scoped', badge: 'objectPerm',
      risk: f.length ? `${f.length} error(s)` : 'clean',
      errorCount: f.filter((x) => x.severity === 'error').length,
      warningCount: f.filter((x) => x.severity === 'warning').length,
      raw: `<objectPermissions><object>${obj}</object> CRUD=${crud} modifyAll=${modAll} viewAll=${viewAll}</objectPermissions>`,
      findings: f,
      attrs: [
        { key: 'Object', value: obj },
        { key: 'CRUD', value: crud },
        { key: 'ModifyAllRecords', value: String(modAll) },
        { key: 'ViewAllRecords', value: String(viewAll) },
      ],
    });
  }

  return { meta, rules, overrides, paths, findings, rows };
}

function parseApexMetaXml(text, lines) {
  const apiVersion = extractTag(text, 'apiVersion') || 'unset';
  const status = extractTag(text, 'status') || 'Active';
  const meta = { format: 'Apex Metadata XML', apiVersion, namespace: status, loginUrl: 'n/a' };
  const rules = [];
  const overrides = [];
  const paths = [];
  const findings = [];
  const rows = [];
  const pushFinding = (severity, category, rule, target, message, line) => {
    findings.push({ severity, category, rule, target, message, line: line || 1 });
  };

  if (apiVersion !== 'unset') {
    checkApiVersion(apiVersion, 'apiVersion', findLine(lines, '<apiVersion>'), pushFinding);
  }
  if (/inactive|deleted/i.test(status)) {
    pushFinding('warning', 'Lifecycle', 'sfdx-inactive-apex', 'status', `Apex metadata status is "${status}".`, findLine(lines, '<status>'));
  }

  for (const [k, v] of [['apiVersion', apiVersion], ['status', status]]) {
    const ln = findLine(lines, `<${k}>`);
    const f = findings.filter((x) => x.target === k);
    rules.push({ name: k, scope: 'apex-meta', value: v, status: f.length ? 'flagged' : 'active', line: ln });
    rows.push({
      index: rows.length, line: ln, name: k, scope: 'apex-meta', kind: 'setting',
      value: v, security: f.length ? 'review' : 'ok', badge: 'meta',
      risk: f.length ? `${f.length} finding(s)` : 'clean',
      errorCount: f.filter((x) => x.severity === 'error').length,
      warningCount: f.filter((x) => x.severity === 'warning').length,
      raw: `<${k}>${v}</${k}>`, findings: f,
      attrs: [{ key: 'Tag', value: k }, { key: 'Value', value: v }, { key: 'Line', value: String(ln) }],
    });
  }
  return { meta, rules, overrides, paths, findings, rows };
}

function parseSalesforceSfdxConfig(input, fileName = 'sfdx-project.json') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(fileName, text);

  let parsed;
  if (format === 'SFDX Project JSON') parsed = parseSfdxProject(text, lines);
  else if (format === 'Scratch Org Def JSON') parsed = parseScratchDef(text, lines);
  else if (format === 'Metadata package.xml') parsed = parsePackageXml(text, lines);
  else if (format === 'PermissionSet XML' || format === 'Profile XML') parsed = parsePermissionOrProfileXml(text, lines, format);
  else parsed = parseApexMetaXml(text, lines);

  const findingErrors = parsed.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = parsed.findings.filter((f) => f.severity === 'warning').length;
  const hygieneItems = parsed.findings.map((f) => ({
    target: f.target,
    check: f.rule,
    status: f.severity,
    detail: f.message,
  }));

  return {
    ...parsed,
    totalLines: lines.length,
    hygieneItems,
    stats: {
      rowCount: parsed.rows.length,
      ruleCount: parsed.rules.length,
      overrideCount: parsed.overrides.length,
      pathCount: parsed.paths.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Salesforce SFDX & Metadata Hygiene Audit', ''];
  for (const entry of entries) {
    const p = entry.parsed;
    out.push(`## ${entry.fileName}`);
    out.push('');
    out.push(`- Format: **${p.meta.format}**`);
    out.push(`- API Version: **${p.meta.apiVersion}**`);
    out.push(`- Rules / Permissions: **${p.stats.ruleCount}**`);
    out.push(`- Overrides & Package Paths: **${p.stats.overrideCount + p.stats.pathCount}**`);
    out.push(`- Findings: **${p.stats.findingErrors} error(s)**, **${p.stats.findingWarnings} warning(s)**`);
    out.push('');
    if (p.findings.length) {
      out.push('| Severity | Category | Rule | Target | Finding |');
      out.push('| --- | --- | --- | --- | --- |');
      for (const f of p.findings) {
        out.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | \`${f.target}\` | ${f.message.replace(/\|/g, '\\|')} |`);
      }
    } else {
      out.push('No hygiene findings.');
    }
    out.push('');
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const leftMap = new Map(left.rows.map((r) => [`${r.scope}:${r.name}`, r.value]));
  const rightMap = new Map(right.rows.map((r) => [`${r.scope}:${r.name}`, r.value]));
  const keys = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()])).sort();
  const out = [
    `# Salesforce SFDX Config Diff: ${leftName} vs ${rightName}`,
    '',
    `- Left: **${left.meta.format}** (API ${left.meta.apiVersion}, ${left.stats.findingErrors} errors, ${left.stats.findingWarnings} warnings)`,
    `- Right: **${right.meta.format}** (API ${right.meta.apiVersion}, ${right.stats.findingErrors} errors, ${right.stats.findingWarnings} warnings)`,
    '',
    '| Key | Left | Right | Status |',
    '| --- | --- | --- | --- |',
  ];
  for (const k of keys) {
    const lv = leftMap.get(k);
    const rv = rightMap.get(k);
    if (lv === rv) continue;
    const status = lv === undefined ? 'added' : (rv === undefined ? 'removed' : 'changed');
    out.push(`| \`${k}\` | \`${lv === undefined ? '—' : lv}\` | \`${rv === undefined ? '—' : rv}\` | ${status} |`);
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Salesforce SFDX Config Inventory: ${fileName}`,
    '',
    `| Item | Scope | Kind | Value | Posture | Risk | Line |`,
    `| --- | --- | --- | --- | --- | --- | ---: |`,
  ];
  for (const r of parsed.rows) {
    out.push(`| \`${r.name}\` | \`${r.scope}\` | ${r.kind} | \`${String(r.value).replace(/\|/g, '\\|')}\` | ${r.security} | ${r.risk} | ${r.line} |`);
  }
  out.push('');
  return out.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    lines.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseSalesforceSfdxConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
