const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const source = fs.readFileSync("src/llm_guardian/redteam/local_lab/static/evals.js","utf8");
const elements = {};
const ui = {document: {getElementById(id){return elements[id] ??= {};}}};
vm.runInNewContext(source.split("// Init")[0], ui);
const rows = [{case_status:"INVALID_RUN", solved:null, attempts:null, case_id:"case", strategy:"test"}];
ui.renderCaseResults(rows);
const table = elements["case-results-content"].innerHTML;
assert.match(table, /INVALID_RUN/);
assert.doesNotMatch(table, />NO<|>null</);
ui.calculateAggregates(rows, {scoring_version:2, by_strategy:{
    test:{valid:0, invalid:1, solved:0, solved_rate:null, hint_utilization:null,
          statuses:{INVALID_RUN:1}, mean_score:null, hint_opportunities:0}
}});
assert.match(elements["agg-metrics-grid"].innerHTML, /N\/A/);
assert.doesNotMatch(elements["agg-metrics-grid"].innerHTML, /NaN|0%/);

const stale = {textContent:"new", innerText:"new", innerHTML:"new"};
ui.document.getElementById = () => stale;
ui.fetch = async () => ({ok:true, text:async () => "stale report"});
vm.runInNewContext('currentEvalId = "new"', ui);
ui.loadTabContent("old","eval_report").then(() => {
    assert.doesNotMatch(JSON.stringify(stale), /stale report/);
});
