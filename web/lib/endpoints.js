// Every API endpoint the web app calls: name -> [method, path template].
//
// api.js turns each entry into a function of the same name. tests/web checks that every
// entry has a fixture in web/mock/, so this table and the fixtures together are the
// contract with the API server. Keep one entry per line in exactly this form; the
// Python test reads the file with a regular expression.
//
// Calling convention (see api.js):
//   api.<name>(...pathParams, payload?, options?)
//   payload is the query string for GET and DELETE, the JSON body otherwise.

export const ENDPOINTS = Object.freeze({
  // Session and identity
  getAuthStatus: ["GET", "/v1/auth/status"],
  login: ["POST", "/v1/auth/login"],
  logout: ["POST", "/v1/auth/logout"],
  setup: ["POST", "/v1/auth/setup"],
  getMfaStatus: ["GET", "/v1/auth/mfa"],
  mfaVerify: ["POST", "/v1/auth/mfa/verify"],
  mfaSetup: ["POST", "/v1/auth/mfa/setup"],
  mfaSetupConfirm: ["POST", "/v1/auth/mfa/setup/confirm"],
  mfaEnroll: ["POST", "/v1/auth/mfa/enroll"],
  mfaEnrollConfirm: ["POST", "/v1/auth/mfa/enroll/confirm"],
  mfaDisable: ["POST", "/v1/auth/mfa/disable"],
  mfaRecoveryCodes: ["POST", "/v1/auth/mfa/recovery-codes"],
  changePassword: ["POST", "/v1/auth/password"],
  revokeOtherSessions: ["POST", "/v1/auth/sessions/revoke-others"],
  getMe: ["GET", "/v1/me"],
  getHome: ["GET", "/v1/home"],
  getPermissions: ["GET", "/v1/permissions"],

  // Query
  runQuery: ["POST", "/v1/query"],
  validateQuery: ["POST", "/v1/query/validate"],
  suggestQuery: ["POST", "/v1/query/suggest"],
  queryHistogram: ["POST", "/v1/query/histogram"],
  exportQuery: ["POST", "/v1/query/export"],
  translateQuery: ["POST", "/v1/query/translate"],
  getQueryContext: ["GET", "/v1/query/context"],
  getQueryHistory: ["GET", "/v1/query/history"],
  tailQuery: ["POST", "/v1/query/tail"],
  listQueryJobs: ["GET", "/v1/query/jobs"],
  startQueryJob: ["POST", "/v1/query/jobs"],
  getQueryJob: ["GET", "/v1/query/jobs/{id}"],
  cancelQueryJob: ["DELETE", "/v1/query/jobs/{id}"],

  // Indexes and fields
  listIndexes: ["GET", "/v1/indexes"],
  createIndex: ["POST", "/v1/indexes"],
  getIndex: ["GET", "/v1/indexes/{name}"],
  updateIndex: ["PATCH", "/v1/indexes/{name}"],
  deleteIndex: ["DELETE", "/v1/indexes/{name}"],
  listIndexFields: ["GET", "/v1/indexes/{name}/fields"],
  listIndexDeletions: ["GET", "/v1/indexes/{name}/deletions"],
  createIndexDeletion: ["POST", "/v1/indexes/{name}/deletions"],
  placeIndexHold: ["POST", "/v1/indexes/{name}/legal-hold"],
  releaseIndexHold: ["DELETE", "/v1/indexes/{name}/legal-hold"],

  // Connections (what the user sees) and the lower-level collect objects
  listSources: ["GET", "/v1/sources"],
  getSource: ["GET", "/v1/sources/{id}"],
  listSourceRecipes: ["GET", "/v1/sources/{id}/recipes"],
  listConnections: ["GET", "/v1/connections"],
  createConnection: ["POST", "/v1/connections"],
  getConnection: ["GET", "/v1/connections/{id}"],
  updateConnection: ["PUT", "/v1/connections/{id}"],
  deleteConnection: ["DELETE", "/v1/connections/{id}"],
  testConnection: ["POST", "/v1/connections/test"],
  discoverConnection: ["POST", "/v1/connections/discover"],
  previewConnection: ["POST", "/v1/connections/preview"],
  getConnectionHealth: ["GET", "/v1/connections/{id}/health"],
  pauseConnection: ["POST", "/v1/connections/{id}/pause"],
  resumeConnection: ["POST", "/v1/connections/{id}/resume"],
  rotateConnection: ["POST", "/v1/connections/{id}/rotate"],
  listConnectionRejects: ["GET", "/v1/connections/{id}/rejects"],
  listThreatFeeds: ["GET", "/v1/threat-feeds"],
  getThreatFeed: ["GET", "/v1/threat-feeds/{id}"],
  createThreatFeed: ["POST", "/v1/threat-feeds"],
  updateThreatFeed: ["PUT", "/v1/threat-feeds/{id}"],
  deleteThreatFeed: ["DELETE", "/v1/threat-feeds/{id}"],
  refreshThreatFeed: ["POST", "/v1/threat-feeds/{id}/refresh"],
  testThreatFeed: ["POST", "/v1/threat-feeds/test"],
  listIntakeEndpoints: ["GET", "/v1/intake/endpoints"],
  listIntakeListeners: ["GET", "/v1/intake/listeners"],
  getIntakeListener: ["GET", "/v1/intake/listeners/{id}"],
  createIntakeListener: ["POST", "/v1/intake/listeners"],
  updateIntakeListener: ["PUT", "/v1/intake/listeners/{id}"],
  deleteIntakeListener: ["DELETE", "/v1/intake/listeners/{id}"],
  clearConnectionRejects: ["DELETE", "/v1/connections/{id}/rejects"],
  listStorageAccounts: ["GET", "/v1/storage-accounts"],
  createStorageAccount: ["POST", "/v1/storage-accounts"],
  getStorageAccount: ["GET", "/v1/storage-accounts/{id}"],
  deleteStorageAccount: ["DELETE", "/v1/storage-accounts/{id}"],
  listIndexRules: ["GET", "/v1/index-rules"],
  createIndexRule: ["POST", "/v1/index-rules"],
  getIndexRule: ["GET", "/v1/index-rules/{id}"],
  updateIndexRule: ["PUT", "/v1/index-rules/{id}"],
  deleteIndexRule: ["DELETE", "/v1/index-rules/{id}"],
  previewIndexRule: ["POST", "/v1/index-rules/preview"],
  listCollectRules: ["GET", "/v1/collect-rules"],
  createCollectRule: ["POST", "/v1/collect-rules"],
  getCollectRule: ["GET", "/v1/collect-rules/{id}"],
  updateCollectRule: ["PUT", "/v1/collect-rules/{id}"],
  deleteCollectRule: ["DELETE", "/v1/collect-rules/{id}"],
  listBackfills: ["GET", "/v1/backfills"],
  createBackfill: ["POST", "/v1/backfills"],
  getBackfill: ["GET", "/v1/backfills/{id}"],
  cancelBackfill: ["DELETE", "/v1/backfills/{id}"],

  // Detections
  listRules: ["GET", "/v1/rules"],
  createRule: ["POST", "/v1/rules"],
  getRule: ["GET", "/v1/rules/{id}"],
  updateRule: ["PUT", "/v1/rules/{id}"],
  deleteRule: ["DELETE", "/v1/rules/{id}"],
  validateRule: ["POST", "/v1/rules/validate"],
  testRule: ["POST", "/v1/rules/test"],
  syncRules: ["POST", "/v1/rules/sync"],
  importSigma: ["POST", "/v1/rules/import-sigma"],
  getRuleCoverage: ["GET", "/v1/rules/coverage"],
  listRuleExceptions: ["GET", "/v1/rules/{id}/exceptions"],
  createRuleException: ["POST", "/v1/rules/{id}/exceptions"],
  deleteRuleException: ["DELETE", "/v1/rules/{id}/exceptions/{eid}"],
  backtestRule: ["POST", "/v1/rules/{id}/backtest"],
  startRulesBacktest: ["POST", "/v1/rules/backtest"],
  listRulesBacktests: ["GET", "/v1/rules/backtest"],
  getRulesBacktest: ["GET", "/v1/rules/backtest/{id}"],
  cancelRulesBacktest: ["DELETE", "/v1/rules/backtest/{id}"],
  promoteRule: ["POST", "/v1/rules/{id}/promote"],
  listRulePacks: ["GET", "/v1/rule-packs"],
  installRulePack: ["POST", "/v1/rule-packs/{id}/install"],

  // Alerts, sinks, cases
  listAlerts: ["GET", "/v1/alerts"],
  getAlertMetrics: ["GET", "/v1/alerts/metrics"],
  getAlertSla: ["GET", "/v1/alerts/sla"],
  getAlert: ["GET", "/v1/alerts/{id}"],
  updateAlert: ["PATCH", "/v1/alerts/{id}"],
  listSinks: ["GET", "/v1/sinks"],
  createSink: ["POST", "/v1/sinks"],
  getSink: ["GET", "/v1/sinks/{id}"],
  updateSink: ["PUT", "/v1/sinks/{id}"],
  deleteSink: ["DELETE", "/v1/sinks/{id}"],
  testSink: ["POST", "/v1/sinks/{id}/test"],
  listCases: ["GET", "/v1/cases"],
  createCase: ["POST", "/v1/cases"],
  getCaseMetrics: ["GET", "/v1/cases/metrics"],
  getCase: ["GET", "/v1/cases/{id}"],
  updateCase: ["PATCH", "/v1/cases/{id}"],
  deleteCase: ["DELETE", "/v1/cases/{id}"],
  addCaseAlerts: ["POST", "/v1/cases/{id}/alerts"],
  addCaseNote: ["POST", "/v1/cases/{id}/notes"],
  addCaseTask: ["POST", "/v1/cases/{id}/tasks"],
  addCasePin: ["POST", "/v1/cases/{id}/pins"],
  exportCase: ["GET", "/v1/cases/{id}/export"],

  // Entities
  searchEntities: ["GET", "/v1/entities"],
  getEntity: ["GET", "/v1/entities/{kind}/{value}"],
  getEntityTimeline: ["GET", "/v1/entities/{kind}/{value}/timeline"],

  // Library
  listSavedQueries: ["GET", "/v1/saved-queries"],
  createSavedQuery: ["POST", "/v1/saved-queries"],
  getSavedQuery: ["GET", "/v1/saved-queries/{id}"],
  updateSavedQuery: ["PUT", "/v1/saved-queries/{id}"],
  deleteSavedQuery: ["DELETE", "/v1/saved-queries/{id}"],
  takeSavedQueryOwnership: ["POST", "/v1/saved-queries/{id}/take-ownership"],
  listLookupTables: ["GET", "/v1/lookup-tables"],
  createLookupTable: ["POST", "/v1/lookup-tables"],
  getLookupTable: ["GET", "/v1/lookup-tables/{name}"],
  updateLookupTable: ["PUT", "/v1/lookup-tables/{name}"],
  deleteLookupTable: ["DELETE", "/v1/lookup-tables/{name}"],
  getLookupTableRows: ["GET", "/v1/lookup-tables/{name}/rows"],
  listDashboards: ["GET", "/v1/dashboards"],
  createDashboard: ["POST", "/v1/dashboards"],
  getDashboard: ["GET", "/v1/dashboards/{id}"],
  updateDashboard: ["PUT", "/v1/dashboards/{id}"],
  deleteDashboard: ["DELETE", "/v1/dashboards/{id}"],

  // Scheduled reports (src/trailgrep/api/routes/reports.py). A run is synchronous: `run`
  // answers with the finished run.
  listReports: ["GET", "/v1/reports"],
  createReport: ["POST", "/v1/reports"],
  previewReport: ["POST", "/v1/reports/preview"],
  getReport: ["GET", "/v1/reports/{id}"],
  updateReport: ["PUT", "/v1/reports/{id}"],
  patchReport: ["PATCH", "/v1/reports/{id}"],
  deleteReport: ["DELETE", "/v1/reports/{id}"],
  runReport: ["POST", "/v1/reports/{id}/run"],
  takeReportOwnership: ["POST", "/v1/reports/{id}/take-ownership"],
  listReportRuns: ["GET", "/v1/reports/{id}/runs"],
  getReportRun: ["GET", "/v1/reports/{id}/runs/{run_id}"],
  downloadReportRun: ["GET", "/v1/reports/{id}/runs/{run_id}/download"],

  // Compliance evidence packs (src/trailgrep/api/routes/compliance.py)
  listCompliancePacks: ["GET", "/v1/compliance/packs"],
  getCompliancePack: ["GET", "/v1/compliance/packs/{id}"],
  getComplianceEvidence: ["GET", "/v1/compliance/packs/{id}/evidence"],
  buildComplianceEvidence: ["POST", "/v1/compliance/packs/{id}/evidence"],
  installCompliancePack: ["POST", "/v1/compliance/packs/{id}/install"],

  // Response playbooks and their runs (src/trailgrep/api/routes/playbooks.py)
  listPlaybooks: ["GET", "/v1/playbooks"],
  createPlaybook: ["POST", "/v1/playbooks"],
  listPlaybookActions: ["GET", "/v1/playbooks/actions"],
  listPlaybookTemplates: ["GET", "/v1/playbooks/templates"],
  getPlaybookSettings: ["GET", "/v1/playbooks/settings"],
  putPlaybookSettings: ["PUT", "/v1/playbooks/settings"],
  getPlaybook: ["GET", "/v1/playbooks/{id}"],
  updatePlaybook: ["PUT", "/v1/playbooks/{id}"],
  patchPlaybook: ["PATCH", "/v1/playbooks/{id}"],
  deletePlaybook: ["DELETE", "/v1/playbooks/{id}"],
  runPlaybook: ["POST", "/v1/playbooks/{id}/run"],
  dryRunPlaybook: ["POST", "/v1/playbooks/{id}/dry-run"],
  listPlaybookRuns: ["GET", "/v1/playbooks/{id}/runs"],
  listAllPlaybookRuns: ["GET", "/v1/playbook-runs"],
  getPlaybookRun: ["GET", "/v1/playbook-runs/{id}"],
  approvePlaybookRun: ["POST", "/v1/playbook-runs/{id}/approve"],
  rejectPlaybookRun: ["POST", "/v1/playbook-runs/{id}/reject"],
  cancelPlaybookRun: ["POST", "/v1/playbook-runs/{id}/cancel"],

  // Analyst pages: alerts and the AI analyst
  updateAlerts: ["PATCH", "/v1/alerts"],
  getAgentStatus: ["GET", "/v1/agent/status"],
  triageAlert: ["POST", "/v1/agent/triage/{alert_id}"],
  listAgentRuns: ["GET", "/v1/agent/runs"],
  getAgentRun: ["GET", "/v1/agent/runs/{id}"],

  // Analyst pages: cases
  removeCaseAlert: ["DELETE", "/v1/cases/{id}/alerts/{alert_id}"],
  updateCaseNote: ["PATCH", "/v1/cases/{id}/notes/{note_id}"],
  deleteCaseNote: ["DELETE", "/v1/cases/{id}/notes/{note_id}"],
  updateCaseTask: ["PATCH", "/v1/cases/{id}/tasks/{task_id}"],
  deleteCaseTask: ["DELETE", "/v1/cases/{id}/tasks/{task_id}"],
  deleteCasePin: ["DELETE", "/v1/cases/{id}/pins/{pin_id}"],
  getCaseSuggestions: ["GET", "/v1/cases/{id}/suggestions"],
  getCaseTimeline: ["GET", "/v1/cases/{id}/timeline"],
  mergeCase: ["POST", "/v1/cases/{id}/merge"],

  // Analyst pages: detections
  getRulePack: ["GET", "/v1/rule-packs/{id}"],
  setRulePackStatus: ["POST", "/v1/rule-packs/{id}/status"],
  getRuleNoise: ["GET", "/v1/rules/noise"],
  getRulesHealth: ["GET", "/v1/rules/health"],
  getRuleOverrides: ["GET", "/v1/rules/{id}/overrides"],
  listRuleVersions: ["GET", "/v1/rules/{id}/versions"],
  getRuleVersion: ["GET", "/v1/rules/{id}/versions/{n}"],
  listRuleMaintenanceWindows: ["GET", "/v1/rules/{id}/maintenance-windows"],
  listRulePackMaintenanceWindows: ["GET", "/v1/rule-packs/{id}/maintenance-windows"],
  revertRule: ["POST", "/v1/rules/{id}/revert"],
  putRuleOverrides: ["PUT", "/v1/rules/{id}/overrides"],
  createRuleMaintenanceWindow: ["POST", "/v1/rules/{id}/maintenance-windows"],
  deleteRuleMaintenanceWindow: ["DELETE", "/v1/rules/{id}/maintenance-windows/{wid}"],

  // Analyst pages: entities
  updateEntity: ["PATCH", "/v1/entities/{kind}/{value}"],
  addEntityNote: ["POST", "/v1/entities/{kind}/{value}/notes"],
  deleteEntityNote: ["DELETE", "/v1/entities/{kind}/{value}/notes/{note_id}"],
  resolveEntities: ["GET", "/v1/entities/resolve"],

  // Analyst pages: dashboards
  runDashboard: ["POST", "/v1/dashboards/{id}/run"],
  previewDashboard: ["POST", "/v1/dashboards/preview"],
  cloneDashboard: ["POST", "/v1/dashboards/{id}/clone"],
  takeDashboardOwnership: ["POST", "/v1/dashboards/{id}/take-ownership"],
  listBuiltinDashboards: ["GET", "/v1/dashboards/builtin"],
  installBuiltinDashboard: ["POST", "/v1/dashboards/builtin/{name}/install"],
  getBuiltinDashboard: ["GET", "/v1/dashboards/builtin/{name}"],
  patchDashboard: ["PATCH", "/v1/dashboards/{id}"],
  exportDashboard: ["GET", "/v1/dashboards/{id}/export"],
  importDashboard: ["POST", "/v1/dashboards/import"],

  // Analyst pages: library
  rollbackLookupTable: ["POST", "/v1/lookup-tables/{name}/rollback"],
  refreshLookupTable: ["POST", "/v1/lookup-tables/{name}/refresh"],
  patchLookupTable: ["PATCH", "/v1/lookup-tables/{name}"],
  addLookupTableRows: ["POST", "/v1/lookup-tables/{name}/rows"],

  // Settings and administration
  listUsers: ["GET", "/v1/users"],
  createUser: ["POST", "/v1/users"],
  updateUser: ["PATCH", "/v1/users/{id}"],
  getUser: ["GET", "/v1/users/{id}"],
  deleteUser: ["DELETE", "/v1/users/{id}"],
  listUserSessions: ["GET", "/v1/users/{id}/sessions"],
  listServiceAccounts: ["GET", "/v1/service-accounts"],
  getServiceAccount: ["GET", "/v1/service-accounts/{id}"],
  listServiceAccountKeys: ["GET", "/v1/service-accounts/{id}/keys"],
  createServiceAccount: ["POST", "/v1/service-accounts"],
  updateServiceAccount: ["PUT", "/v1/service-accounts/{id}"],
  deleteServiceAccount: ["DELETE", "/v1/service-accounts/{id}"],
  createServiceAccountKey: ["POST", "/v1/service-accounts/{id}/keys"],
  revokeServiceAccountKey: ["DELETE", "/v1/service-accounts/{id}/keys/{key_id}"],
  endUserSessions: ["DELETE", "/v1/users/{id}/sessions"],
  resetUserMfa: ["POST", "/v1/users/{id}/mfa/reset"],
  listSessions: ["GET", "/v1/sessions"],
  deleteSession: ["DELETE", "/v1/sessions/{id}"],
  listRoles: ["GET", "/v1/roles"],
  createRole: ["POST", "/v1/roles"],
  getRole: ["GET", "/v1/roles/{id}"],
  updateRole: ["PUT", "/v1/roles/{id}"],
  deleteRole: ["DELETE", "/v1/roles/{id}"],
  listApiKeys: ["GET", "/v1/api-keys"],
  createApiKey: ["POST", "/v1/api-keys"],
  deleteApiKey: ["DELETE", "/v1/api-keys/{id}"],
  getUsage: ["GET", "/v1/usage"],
  getUsageEstimate: ["GET", "/v1/usage/estimate"],
  getUsageQuote: ["GET", "/v1/usage/quote"],
  getUsageSummary: ["GET", "/v1/usage/summary"],
  getUsageBudget: ["GET", "/v1/usage/budget"],
  putUsageBudget: ["PUT", "/v1/usage/budget"],
  getAudit: ["GET", "/v1/audit"],
  getDemo: ["GET", "/v1/demo"],
  loadDemoData: ["POST", "/v1/demo/seed"],
  removeDemoData: ["DELETE", "/v1/demo"],
  getStatus: ["GET", "/v1/status"],
  getHealth: ["GET", "/v1/health"],
  getHealthSources: ["GET", "/v1/health/sources"],
  getHealthRules: ["GET", "/v1/health/rules"],
  getHealthSinks: ["GET", "/v1/health/sinks"],
  getHealthEngine: ["GET", "/v1/health/engine"],
  getHealthIngest: ["GET", "/v1/health/ingest"],
  getHealthStorage: ["GET", "/v1/health/storage"],
  getHealthHistory: ["GET", "/v1/health/history"],

  // Connections pages: the setup flow
  linkStorageAccount: ["POST", "/v1/storage-accounts/link"],
  estimateConnection: ["POST", "/v1/connections/estimate"],
  updateStorageAccount: ["PUT", "/v1/storage-accounts/{id}"],
  testStorageAccount: ["POST", "/v1/storage-accounts/{id}/test"],
  estimateBackfill: ["POST", "/v1/backfills/estimate"],

  // Settings pages
  listSettings: ["GET", "/v1/settings"],
  getSetting: ["GET", "/v1/settings/{name}"],
  putSetting: ["PUT", "/v1/settings/{name}"],
  deleteSetting: ["DELETE", "/v1/settings/{name}"],
  putAlertSla: ["PUT", "/v1/alerts/sla"],
  getSecretsStatus: ["GET", "/v1/admin/secrets"],
  rotateSecrets: ["POST", "/v1/admin/secrets/rotate"],
  listSsoConnections: ["GET", "/v1/sso-connections"],
  createSsoConnection: ["POST", "/v1/sso-connections"],
  getSsoConnection: ["GET", "/v1/sso-connections/{id}"],
  updateSsoConnection: ["PUT", "/v1/sso-connections/{id}"],
  deleteSsoConnection: ["DELETE", "/v1/sso-connections/{id}"],
  listScimTokens: ["GET", "/v1/scim-tokens"],
  createScimToken: ["POST", "/v1/scim-tokens"],
  deleteScimToken: ["DELETE", "/v1/scim-tokens/{id}"],
  listSinkTypes: ["GET", "/v1/sink-types"],
  previewSink: ["POST", "/v1/sinks/preview"],
});

// Not a fetch: the browser navigates here to begin single sign-on.
export const OIDC_START_PATH = "/v1/auth/oidc/start";

// "/v1/alerts/{id}" + ["a 1"] -> "/v1/alerts/a%201". Throws when a parameter is missing.
export function fillPath(template, args) {
  let i = 0;
  const path = template.replace(/\{([a-z_]+)\}/g, (whole, name) => {
    const value = args[i];
    i += 1;
    if (value === undefined || value === null || value === "") {
      throw new Error("Missing path parameter '" + name + "' for " + template);
    }
    return encodeURIComponent(String(value));
  });
  return { path, used: i };
}

export function pathParamCount(template) {
  return (template.match(/\{[a-z_]+\}/g) || []).length;
}

// The fixture file that holds an endpoint's example response:
//   GET /v1/connections/{id}/health -> "GET_v1_connections_ID_health.json"
// Upper-case words are path parameters.
export function fixtureName(method, template) {
  const parts = template.split("/").filter(Boolean).map((segment) => {
    const m = /^\{([a-z_]+)\}$/.exec(segment);
    return m ? m[1].toUpperCase() : segment;
  });
  return method + "_" + parts.join("_") + ".json";
}
