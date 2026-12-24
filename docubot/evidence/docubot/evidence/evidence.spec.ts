// Evidence for the Microsoft Graph API Security v2 connector on a FortiSOAR box: its configuration and a use-case playbook run.
// Read-only: nothing is created, enabled or deleted. The record and the run below belong to the box the pictures come from:
// point them at your own.
//   make chapter T=../../ConnectorsV2/microsoft-graph-api-security/docubot/evidence CH=evidence      (from the docubot kit)
import { chapter, fortisoar, fortisoarPolicy, waitForAngular, type StepCtx } from 'docubot';
import * as h from './helpers';

const C = {
  label: 'Microsoft Graph API Security v2',
  major: 4,   // its version line: an older connector can have the same name
  config: 'M365 Lab',
  alertSourceId: 'graphsec-da7a77bec7-4bd5-474d-8f8d-62d38cf47edb_1',
  alertProof: 'da7a77bec7',
  runName: 'Acknowledge and Investigate Graph Security Alert',
  runMatch: 'Acknowledge and Investigate',
  runExpect: 'Acknowledge and Investigate',
};
const must = (ok: boolean, msg: string): void => { if (!ok) throw new Error(msg); };

async function configuration(ctx: StepCtx): Promise<void> {
  const soar = await ctx.open(fortisoar, 'soar');
  await soar.ui.contentHub.openConnector(C.label);
  await soar.ui.contentHub.openConnectorTab('Configurations');
  must(await soar.ui.contentHub.selectConfig(C.config), `${C.label} has no configuration named ${C.config}`);
  await soar.shot('graph-01-configuration', { expect: 'Configurations' });
}

async function ingestion(ctx: StepCtx): Promise<void> {
  const soar = await ctx.open(fortisoar, 'soar');
  await soar.raw('Data Ingestion: no driver method opens a connector row', async (page) => {
    await page.goto(`${soar.base()}/data-ingestion`, { waitUntil: 'domcontentloaded', timeout: 60_000 });
    const panel = page.locator('.ingestion-panel').filter({ has: page.locator('a.accordion-toggle').filter({ hasText: C.label }).filter({ hasText: new RegExp(`Connector Version ${C.major}\\.`) }) }).last();
    await panel.waitFor({ state: 'visible', timeout: 120_000 });
    await panel.locator('a.accordion-toggle').first().click();
    // The row opens on "Please wait": its configurations and their schedules follow.
    await panel.locator('.panel-collapse').getByText(C.config, { exact: true }).first().waitFor({ state: 'visible', timeout: 60_000 });
    await panel.scrollIntoViewIfNeeded();
    await waitForAngular(page);
  });
  await soar.shot('graph-02-ingestion', { expect: C.config });
}

async function ingestedAlert(ctx: StepCtx): Promise<void> {
  const soar = await ctx.open(fortisoar, 'soar');
  const found = (await soar.records.list('alerts', `sourceId=${C.alertSourceId}`)).find((r) => r.sourceId === C.alertSourceId);
  must(!!found, `no alert has the source id ${C.alertSourceId}`);
  const id = String(found!['@id'] ?? '').split('/').pop() ?? '';
  await soar.ui.modules.openModuleList('alerts');
  await soar.ui.modules.openRecord('alerts', id);
  await soar.raw('the record view keeps zero-size inputs that the picture check reads', (page) =>
    h.withoutZeroSizeInputs(page, async () => { await soar.shot('graph-03-ingested-alert', { expect: C.alertProof }); }));
}

/** The use-case run open in the playbook logs, finished without an error. */
async function openRun(ctx: StepCtx) {
  const soar = await ctx.open(fortisoar, 'soar');
  await soar.raw('a full page load, so nothing covers the logs panel', (page) => h.freshApp(page));
  await soar.ui.executionLog.openExecutionLogs();
  await soar.ui.executionLog.clearLogTagsFilter();
  await soar.ui.executionLog.showHistorical();
  await soar.ui.executionLog.selectRun(C.runMatch, { pages: 60, timeoutMs: 240_000 });
  const run = await soar.ui.executionLog.runSummary();
  must(run.name.includes(C.runExpect) && /^FINISHED/i.test(run.status) && !/error/i.test(run.status), `the run is "${run.name}", ${run.status}`);
  return soar;
}

async function usecaseRun(ctx: StepCtx): Promise<void> {
  const soar = await openRun(ctx);
  await soar.shot('graph-04-usecase-run', { expect: C.runExpect });
}

export default chapter('evidence', {
  devices: ['soar'],
  policy: fortisoarPolicy,
  stepTimeoutMs: 720_000,
  steps: {
    'ev01-01-configuration': (ctx) => configuration(ctx),
    'ev01-02-ingestion': (ctx) => ingestion(ctx),
    'ev01-03-ingested-alert': (ctx) => ingestedAlert(ctx),
    'ev01-04-usecase-run': (ctx) => usecaseRun(ctx),
  },
});
