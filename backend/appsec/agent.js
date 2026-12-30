// Sidecar of the embedded open-appsec agent. It applies the policy the backend generates, keeps learning data in
// PostgreSQL and records security events. The agent is started once the first policy is in place.
import { execFile } from "node:child_process";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import pg from "pg";
import { postgresOptions, retryDelay } from "../lib/ha.js";
import { unlock } from "../lib/ha-crypto.js";
import { createProbes } from "../lib/ha-health.js";
import { createBuffer, parseEvent, parseFailure } from "./events.js";
import { createLearning, createTraffic, detectionRow, readReports } from "./learning.js";
import { createController, createEngine } from "./model-agent.js";
import { createRollout } from "./model-rollout.js";
import { policyAssets, policyHosts, policyRevision } from "./policy.js";
import { createStore, prune } from "./store.js";
import { createTail } from "./tail.js";
import { createTuning } from "./tuning.js";

// Written by the unprivileged backend; only its content is used
const source = "/data/.ha/waf/local_policy.yaml";
const policyFile = "/ext/appsec/local_policy.yaml";
// Written here, read by the backend. Root owned, so the backend cannot redirect these writes.
const statusFile = "/run/npm-appsec/agent.json";
const run = promisify(execFile);
const log = (message) => console.log(`[npm-appsec] ${message}`);
const node = process.env.NPM_NODE_NAME || hostname();

const options = postgresOptions(process.env);
const pool = new pg.Pool({
	host: options.host,
	port: options.port,
	user: options.user,
	password: options.password,
	database: options.name,
	ssl: options.ssl,
	max: 3,
	connectionTimeoutMillis: options.connectionTimeoutMillis,
	query_timeout: 30000,
});
pool.on("error", (err) => log(`Database connection lost (${err.code || err.name})`));
const query = (text, values) => pool.query(text, values);

// A policy change reloads the processes a model change restarts, so they take turns
let lane = Promise.resolve();
const exclusive = (fn) => {
	const result = lane.then(fn);
	lane = result.catch(() => {});
	return result;
};
const probes = createProbes({ appsec: true, status: () => null });
const probe = async () => (await probes.waf()).code === 200;
let controller;

// revision and hosts describe the policy the agent is enforcing, never one that is only wanted
const status = { revision: "0", hosts: {}, healthy: false, error: "starting" };
let applied = "";
let rejected = "";
let retryAt = 0;

function replace(file, text, mode) {
	writeFileSync(`${file}.new`, text, { mode });
	renameSync(`${file}.new`, file);
}

const publish = () =>
	replace(
		statusFile,
		// The backend must not take hosts that fail open off inspection for a planned model change
		JSON.stringify({ ...status, switching: controller?.isSwitching() ?? false, time: Date.now() }),
		0o644,
	);

const read = (file) => {
	try {
		return readFileSync(file, "utf8");
	} catch {
		return "";
	}
};

async function applyFile() {
	// open-appsec-ctl exits non-zero even after success, so read its output
	const result = await run("open-appsec-ctl", ["--apply-policy", policyFile], { timeout: 180000 }).catch(
		(err) => err,
	);
	return /New policy applied|Policy didn't changed/.test(result.stdout ?? "");
}

const body = (text) => text.replace(/^#.*\n/gm, "");

// The agent applies a new policy only while it can reach the vendor service, so a failure is retried. Meanwhile it
// keeps enforcing the policy it last loaded.
const retryAfter = 120000;
let applying = false;

async function update() {
	const next = read(source);
	if (!next) return;
	const revision = policyRevision(next);
	if (body(next) === body(applied)) {
		status.revision = revision;
		status.hosts = policyHosts(next);
		status.error = "";
		return;
	}
	if (body(next) === body(rejected) && Date.now() < retryAt) return;
	replace(policyFile, next, 0o600);
	if (await exclusive(applyFile)) {
		applied = next;
		rejected = "";
		status.revision = revision;
		status.hosts = policyHosts(next);
		status.error = "";
		log(`Applied policy of revision ${revision}`);
		return;
	}
	// The file the agent may reload by itself goes back to what is in force
	replace(policyFile, applied, 0o600);
	rejected = next;
	retryAt = Date.now() + retryAfter;
	status.error = `Policy of revision ${revision} is not applied yet. The vendor service may be unreachable.`;
	log(status.error);
}

// The orchestration service records the time of the last policy it loaded successfully
function enforcing() {
	try {
		const value = JSON.parse(readFileSync("/etc/cp/conf/orchestration_status.json", "utf8"));
		return Boolean(value["Last policy update"]) && value["Last policy update"] !== "None";
	} catch {
		return false;
	}
}

const buffer = createBuffer();
const traffic = createTraffic({ query, node });
const tuning = createTuning({ env: process.env, options, log, storageQuery: query });
const learning = createLearning({ query, node, tuning, log });
const tail = createTail("/var/log/nano_agent", /^cp-nano-http-transaction-handler\.log/, (line) => {
	const event = parseEvent(line);
	buffer.add(event);
	const detection = event && detectionRow(line);
	if (!detection) return;
	traffic.detection(detection);
	learning.add(detection);
});
// Requests the attachment could not inspect, reported in the hosts' error logs
const failures = createTail("/data/logs", /^proxy-host-\d+_error\.log$/, (line) => {
	const failure = parseFailure(line);
	buffer.add(failure);
	if (failure) traffic.failure(failure);
});

// The agent's own traffic and threat counters, posted every ten minutes per application
function onReport(body, tenant) {
	for (const report of readReports(body)) {
		traffic.report(report);
		learning.add(report.row);
	}
	learning.seen(tenant);
}

async function flush() {
	const { rows, dropped } = buffer.take();
	if (dropped) log(`${dropped} security events were not recorded: buffer full`);
	if (!rows.length) return;
	const columns = ["time", "node", "host", "action", "incident", "severity", "source_ip", "method", "path"];
	columns.push("matched", "count", "confidence");
	const values = [];
	const tuples = rows.map((row) => {
		const start = values.length;
		values.push(...columns.map((column) => (column === "node" ? node : row[column])));
		return `(${columns.map((_, i) => `$${start + i + 1}`).join(",")})`;
	});
	try {
		await query(`INSERT INTO npm_ha.security_event (${columns.join(",")}) VALUES ${tuples.join(",")}`, values);
	} catch (err) {
		buffer.restore(rows);
		throw err;
	}
}

// Initial state. A cold container waits here for PostgreSQL and for the backend's first policy.
publish();
for (let attempt = 0; ; attempt++) {
	try {
		const {
			rows: [cluster],
		} = await query("SELECT cluster_id FROM npm_ha.cluster");
		unlock(cluster.cluster_id);
		break;
	} catch (err) {
		log(`Waiting for PostgreSQL (${err.code || err.message})`);
		await delay(retryDelay(attempt));
	}
}
while (!read(source)) await delay(1000);
applied = read(source);
replace(policyFile, applied, 0o600);

controller = createController({
	rollout: createRollout({ query, node }),
	engine: createEngine({ probe }),
	probe,
	policyLoaded: enforcing,
	publish: () => publish(),
	exclusive,
	log,
});
// The start script waits for this, so that the agent starts with the selected model or not at all
for (let attempt = 0; ; attempt++) {
	try {
		await controller.boot();
		break;
	} catch (err) {
		log(`Waiting for the selected ML model (${err.code || err.message})`);
		await delay(retryDelay(attempt));
	}
}

// Downloading and switching take a while and run beside status, events and policy updates
let changing = false;
async function changeModel() {
	try {
		await controller.tick();
	} catch (err) {
		log(`Model management unavailable (${err.code || err.message}). The loaded model stays in force.`);
	} finally {
		changing = false;
	}
}

createStore({ query, syncPort: 8191, log, onReport }).listen(8190, "127.0.0.1", () => {
	log("Learning storage ready");
	writeFileSync("/tmp/npm-appsec-ready", "");
});

let flushAt = 0;
let pruneAt = 0;
let computing = false;
// The domains the agent is enforcing a policy for: one application each
const assets = () => policyAssets(applied);
for (;;) {
	await delay(2000);
	try {
		tail();
		failures();
		const loaded = enforcing();
		// The first policy is the one the agent found when it started
		if (loaded && !status.healthy && status.revision === "0") {
			status.revision = policyRevision(applied);
			status.hosts = policyHosts(applied);
			status.error = "";
		}
		status.healthy = loaded;
		// Applying can take minutes and must not hold up status or events
		if (!status.healthy) status.error = "No policy loaded yet";
		else if (!applying) {
			applying = true;
			update()
				.catch((err) => log(`Policy update failed (${err.code || err.message})`))
				.finally(() => {
					applying = false;
				});
		}
		publish();
		if (!changing) {
			changing = true;
			changeModel();
		}
		if (Date.now() > flushAt) {
			flushAt = Date.now() + 10000;
			await flush();
			await traffic.flush().catch((err) => log(`Statistics not saved (${err.code || err.message})`));
			await learning.flush().catch((err) => log(`Learning events not saved (${err.code || err.message})`));
		}
		// Takes seconds and must not hold up status or events
		if (!computing && status.healthy) {
			computing = true;
			learning
				.compute(assets(), applied)
				.catch((err) => log(`Learning statistics failed (${err.code || err.message})`))
				.finally(() => {
					computing = false;
				});
		}
		if (Date.now() > pruneAt) {
			pruneAt = Date.now() + 86400000;
			await prune(query);
			await learning.prune().catch((err) => log(`Learning events not pruned (${err.code || err.message})`));
		}
	} catch (err) {
		log(`Sidecar error (${err.code || err.message}). The loaded policy stays active.`);
	}
}
