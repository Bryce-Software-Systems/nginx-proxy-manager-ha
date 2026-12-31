import assert from "node:assert/strict";
import { test } from "node:test";
import { detectionRow, partition, readReports } from "../appsec/learning.js";
import { readSuggestions, readStatistics, serviceConfig, summaryOnly, tuningDatabase } from "../appsec/tuning.js";
import { applicationStatistics } from "../lib/ha-appsec.js";

const telemetry = (eventName, eventData) =>
	Buffer.from(
		JSON.stringify({
			log: { eventTime: "2026-12-30T10:15:00.000", eventName, eventSource: { assetId: "a.test" }, eventData },
		}),
	);

test("only the agent's main report feeds the request totals", () => {
	const [main] = readReports(telemetry("WAAP telemetry", { reservedNgenA: 10, reservedNgenJ: 2 }));
	assert.equal(main.counters.requests, 10);
	assert.equal(main.counters.threat_high, 2);
	assert.equal(main.row.reservedngena, 10);
	const [other] = readReports(telemetry("WAAP traffic telemetry", { reservedNgenA: 7, reservedNgenG: 6 }));
	assert.deepEqual(other.counters, { response_2xx: 6, response_4xx: 0, response_5xx: 0 });
	assert.equal(other.row, null);
	assert.deepEqual(readReports(telemetry("Waap Metrics", { reservedNgenA: 10 })), []);
	assert.deepEqual(readReports(Buffer.from("nonsense")), []);
});

test("detections are stored without request contents", () => {
	const row = detectionRow(
		`{"eventTime":"2026-12-30T10:15:00.000","eventName":"Web Request","eventSeverity":"High","eventAudience":"Security","eventData":{"securityAction":"Detect","assetId":"a.test","httpSourceId":"session=topsecret","httpUriPath":"/x?token=topsecret","matchedSample":"topsecret","httpRequestBody":"topsecret","logIndex":3}}`,
	);
	assert.ok(!JSON.stringify(row).includes("topsecret"));
	assert.equal(row.httpuripath, "/x");
	assert.equal(row.logindex, 3);
	assert.deepEqual(partition(Date.parse("2026-12-31T23:59:00Z")), {
		name: "appsec_2027_01_01",
		from: "2026-12-31",
		to: "2027-01-01",
	});
});

test("what open-appsec has not reported is unknown, never zero or ready", () => {
	assert.equal(readStatistics({ readiness: 0, readinessDisplayName: "No Data" }).learning_level, null);
	const hosts = [{ id: 1, domain_names: ["a.test"], protected: true, mode: "detect" }];
	const empty = { counters: [], replicas: [], learning: [], run: {} };
	const [app] = applicationStatistics(empty, hosts, { canary: "c" }).apps;
	for (const key of ["requests", "threats", "threat_percent", "confidence", "failures_blocked", "learning"])
		assert.equal(app[key], null, key);
	assert.equal(app.switch_to_prevent, false);
});

test("prevention is recommended only when open-appsec says so, for a current result", () => {
	const hosts = [{ id: 1, domain_names: ["a.test"], protected: true, mode: "detect" }];
	const verdict = (recommendation, stale = false) =>
		applicationStatistics(
			{
				counters: [
					{ asset: "a.test", metric: "requests", total: "200" },
					{ asset: "a.test", metric: "threat_high", total: "3" },
					{ asset: "c", metric: "requests", total: "999" },
				],
				replicas: [{ name: "static" }],
				learning: [{ asset: "a.test", statistics: { recommendation }, suggestions: [], stale }],
				run: {},
			},
			hosts,
			{ canary: "c" },
		);
	assert.equal(verdict("Prevent Critical Severity Events").apps[0].switch_to_prevent, true);
	assert.equal(verdict("Prevent Critical Severity Events", true).apps[0].switch_to_prevent, false);
	assert.equal(verdict("Keep Learning").apps[0].switch_to_prevent, false);
	assert.equal(verdict("Keep Learning").totals.requests, 200);
	assert.equal(verdict("Keep Learning").totals.threat_percent, null);
});

test("the tuning service may only write its summaries, and its numbers keep their type", () => {
	assert.ok(summaryOnly("svc/0a1b/attributes.data"));
	assert.ok(!summaryOnly("local/a.test/tuning/decisions.data"));
	const config = serviceConfig(
		'server:\n  port: 80\nlog:\n  level: "debug"\ntuning:\n  minRatio: 10.0\npolicy:\n  path: "/x"',
		25000,
	);
	assert.match(config, /port: 25000\n/);
	assert.match(config, /minRatio: 10\.0\n/);
	const main = { name: "npm", user: "npm_runtime" };
	const env = { NPM_APPSEC_TUNING_DB: "npm_appsec", NPM_APPSEC_TUNING_PASSWORD: "p" };
	assert.equal(tuningDatabase({}, main), null);
	assert.equal(tuningDatabase(env, main).user, "npm_tuning");
	assert.throws(() => tuningDatabase({ ...env, NPM_APPSEC_TUNING_DB: "npm" }, main));
	assert.throws(() => tuningDatabase({ ...env, NPM_APPSEC_TUNING_USER: "npm_runtime" }, main));
	assert.throws(() => tuningDatabase({ NPM_APPSEC_TUNING_DB: "npm_appsec" }, main));
	assert.deepEqual(readSuggestions({ tuningEvents: [{ decision: "undecided", eventTitle: "" }] }), []);
});
