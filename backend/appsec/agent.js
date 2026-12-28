// Sidecar inside the open-appsec agent container. It rebuilds the policy from PostgreSQL into tmpfs, serves learning
// storage on loopback and applies new policy revisions. The entrypoint starts the agent once the policy file exists.
import { execFile } from "node:child_process";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import pg from "pg";
import { postgresOptions, retryDelay } from "../lib/ha.js";
import { open, unlock } from "../lib/ha-crypto.js";
import { renderPolicy } from "./policy.js";
import { createStore, prune } from "./store.js";

const policyFile = "/ext/appsec/local_policy.yaml";
const run = promisify(execFile);
const log = (message) => console.log(`[npm-appsec] ${message}`);

const options = postgresOptions(process.env);
const pool = new pg.Pool({
	host: options.host,
	port: options.port,
	user: options.user,
	password: options.password,
	database: options.name,
	ssl: options.ssl,
	max: options.pool.max,
	connectionTimeoutMillis: options.connectionTimeoutMillis,
	query_timeout: 30000,
});
pool.on("error", (err) => log(`Database connection lost (${err.code || err.name})`));
const query = (text, values) => pool.query(text, values);

let applied = 0n;
let failed = 0n;
let detail = "starting";

async function fetchPolicy() {
	const { rows } = await query("SELECT revision, payload FROM npm_ha.appsec_policy");
	if (!rows.length) throw new Error("No policy");
	const revision = BigInt(rows[0].revision);
	return { revision, render: () => renderPolicy(open("appsec-policy:" + revision, rows[0].payload).yaml) };
}

function write(text) {
	writeFileSync(policyFile + ".new", text, { mode: 0o600 });
	renameSync(policyFile + ".new", policyFile);
}

async function applyFile() {
	// open-appsec-ctl exits non-zero even after success, so read its output
	const result = await run("open-appsec-ctl", ["--apply-policy", policyFile], { timeout: 180000 }).catch(
		(err) => err,
	);
	return /New policy applied|Policy didn't changed/.test(result.stdout ?? "");
}

async function update() {
	const next = await fetchPolicy();
	if (next.revision < applied) throw new Error("Policy history regressed");
	if (next.revision === applied || next.revision === failed) return;
	const previous = readFileSync(policyFile, "utf8");
	try {
		write(next.render());
		if (!(await applyFile())) throw new Error("open-appsec rejected the policy");
		applied = next.revision;
		detail = "";
		log(`Applied policy revision ${applied}`);
	} catch (err) {
		failed = next.revision;
		detail = `policy revision ${next.revision} rejected`;
		log(`${detail}: ${err.message}. Keeping revision ${applied}.`);
		write(previous);
		await applyFile();
	}
}

// The orchestration service records the time of the last policy it loaded successfully
function enforcing() {
	try {
		const status = JSON.parse(readFileSync("/etc/cp/conf/orchestration_status.json", "utf8"));
		return Boolean(status["Last policy update"]) && status["Last policy update"] !== "None";
	} catch {
		return false;
	}
}

const heartbeat = () =>
	query(
		`INSERT INTO npm_ha.node (name, kind, revision, healthy, detail) VALUES ($1, 'appsec', $2, $3, $4)
		ON CONFLICT (name, kind) DO UPDATE SET revision = excluded.revision, healthy = excluded.healthy,
		detail = excluded.detail, seen_at = now()`,
		[process.env.NPM_NODE_NAME || hostname(), applied.toString(), enforcing() && !detail, detail],
	);

// Initial policy. A cold container waits here for PostgreSQL.
for (let attempt = 0; ; attempt++) {
	try {
		const {
			rows: [cluster],
		} = await query("SELECT cluster_id FROM npm_ha.cluster");
		unlock(cluster.cluster_id);
		const first = await fetchPolicy();
		write(first.render());
		applied = first.revision;
		detail = "";
		break;
	} catch (err) {
		log(`Waiting for PostgreSQL and a valid policy (${err.code || err.message})`);
		await delay(retryDelay(attempt));
	}
}

createStore({ query, log }).listen(80, "127.0.0.1", () => {
	log("Learning storage ready");
	writeFileSync("/tmp/npm-appsec-ready", "");
});

let pruneAt = 0;
let agentStarted = false;
for (;;) {
	await delay(5000);
	try {
		agentStarted ||= enforcing();
		if (agentStarted) await update();
		await heartbeat();
		if (Date.now() > pruneAt) {
			await prune(query);
			pruneAt = Date.now() + 86400000;
		}
	} catch (err) {
		log(`PostgreSQL or policy unavailable (${err.code || err.message}). Keeping the loaded policy.`);
	}
}
