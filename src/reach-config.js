'use strict';
module.exports = {
  prefix: 'zovoSalesforceSfdx',
  triesKey: 'zovoSalesforceSfdx.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSalesforceSfdxConfig', title: 'Audit Salesforce SFDX config', command: 'zovoSalesforceSfdx.auditSalesforceSfdxConfig' },
    { id: 'diffSalesforceSfdxConfig', title: 'Compare two Salesforce configs', command: 'zovoSalesforceSfdx.diffSalesforceSfdxConfig' },
    { id: 'exportSalesforceSfdxInventory', title: 'Export Salesforce config report', command: 'zovoSalesforceSfdx.exportSalesforceSfdxInventory' },
  ],
};
