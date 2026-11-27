# Salesforce SFDX Config Audit for VS Code

Inspect `sfdx-project.json`, `project-scratch-def.json`, `package.xml`, `*.permissionset-meta.xml`, `*.profile-meta.xml`, `*.cls-meta.xml` and `*.trigger-meta.xml` files in VS Code with zero network calls. Salesforce org metadata often hides over-privileged `ModifyAllData` or `ViewAllData` grants, object-level `modifyAllRecords`, legacy API versions below 58.0, wildcard `package.xml` manifests and insecure HTTP login URLs. This extension parses Salesforce SFDX and metadata files statically in plain JavaScript without connecting to an org or running Salesforce CLI.

![Salesforce SFDX Config Audit showing API version, package directories, permissions and hygiene findings](https://github.com/theluckystrike/zovo-salesforce-sfdx-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- Salesforce DX project and scratch org definitions (`sfdx-project.json`, `project-scratch-def.json`).
- Metadata API deployment manifests (`package.xml`).
- Security and Apex metadata XML (`*.permissionset-meta.xml`, `*.profile-meta.xml`, `*.cls-meta.xml`, `*.trigger-meta.xml`).

## The free part

- Summary bar: shows metadata format, API version, namespace or org edition, permission/member count, package directories and hygiene findings.
- Config table: lists every parsed setting, package directory, metadata member, user permission and object CRUD grant with scope, value and risk status.
- Permissions & Members view: lists user permissions, object CRUD flags (`modifyAllRecords`/`viewAllRecords`) and `package.xml` metadata types.
- Packages & Paths view: lists `packageDirectories`, `packageAliases` and scratch org features.
- Hygiene & Findings view: flags `ModifyAllData`, `ViewAllData`, `AuthorApex`, `ManageUsers`, `modifyAllRecords`, legacy API versions, HTTP login URLs, missing default package directories, wildcard manifests and inactive Apex classes.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security and API-version audit for one Salesforce file or a folder, compare two SFDX, `package.xml` or PermissionSet configs in Markdown, or export Markdown and CSV metadata inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Enterprise Salesforce repositories contain hundreds of XML lines per PermissionSet or Profile and dozens of package directories. A local auditor puts over-privileged grants, object CRUD exposure and API version drift on one screen without authenticating to Salesforce.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-salesforce-sfdx-auditor/](https://vscode.zovo.one/extensions/zovo-salesforce-sfdx-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), view all Zovo extensions at [vscode.zovo.one](https://vscode.zovo.one/), or check [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [IAM Policy Viewer](https://open-vsx.org/extension/zovo/zovo-iam-policy-viewer), [SAML 2.0 & OIDC SSO Viewer](https://open-vsx.org/extension/zovo/zovo-saml-oidc-inspector), [XML & XPath Tools](https://open-vsx.org/extension/zovo/zovo-xml-xpath-tools).
