import { randomUUID } from "node:crypto";
import fs from "node:fs";
import { hostname } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { policyHosts } from "../appsec/policy.js";
import { defaultSecurity, effectiveHost, protectedHost, upgradeSecurity } from "../appsec/security.js";
import db, { transactionScope } from "../db.js";
import { global as logger } from "../logger.js";
import errs from "./error.js";
import { appsecEnabled } from "./ha.js";
import { forgetNodes, heartbeat, pruneEvents, pruneTraffic } from "./ha-appsec.js";
import { open, seal, unlock } from "./ha-crypto.js";
import { capture, discard, point, stage, validate } from "./ha-files.js";
import { createProbes } from "./ha-health.js";
import { bypassesInspection } from "./ha-nginx.js";
import { checkWriter, verifySchema } from "./ha-schema.js";
import { policyFor } from "./ha-security.js";
import { agentState, createReporter } from "./ha-status.js";
import { configureMutation, mutationWatchdog, setMutationPhase } from "./ha-transaction.js";

let identity;
let revision = 0n;
let active;
let queue = Promise.resolve();
let stopping = false;
let pending = 0;
let timer;
// Security settings, protection summary and fail-open state of the active generation
let security = defaultSecurity();
let summary = { protected: 0, fail_open: [], fail_closed: 0 };
let bypassed = false;
// Host fingerprints of the policy the active generation asks for
let wanted = {};
const failed = new Error("Request rejected");
const policyPath = "/data/.ha/waf/local_policy.yaml";

export const currentSecurity = () => transactionScope.getStore()?.security ?? security;
export const protectionSummary = () => ({ ...summary, bypassed });

// The agent sidecar applies whatever is here
function publishPolicy(dir, next) {
	const policy = policyFor(dir, next);
	if (!policy) return;
	wanted = policyHosts(policy);
	fs.mkdirSync("/data/.ha/waf", { recursive: true, mode: 0o700 });
	fs.writeFileSync(`${policyPath}.new`, policy, { mode: 0o600 });
	fs.renameSync(`${policyPath}.new`, policyPath);
}

function serial(fn) {
	const result = queue.then(fn);
	queue = result.catch(() => {});
	return result;
}

async function activate(dir, next) {
	const previous = active;
	publishPolicy(dir, next);
	point("live", dir);
	try {
		if (fs.statSync("/run/nginx/nginx.pid", { throwIfNoEntry: false })?.size) {
			const pid = Number(fs.readFileSync("/run/nginx/nginx.pid", "utf8"));
			if (!Number.isSafeInteger(pid) || pid <= 1) throw new Error("Invalid master PID");
			const workers = () =>
				fs.readdirSync("/proc").filter((child) => {
					if (!/^\d+$/.test(child)) return false;
					try {
						const dir = "/proc/" + child;
						return (
							fs.readFileSync(dir + "/stat", "utf8").split(" ")[3] === String(pid) &&
							fs.readFileSync(dir + "/cmdline", "utf8").startsWith("nginx: worker process")
						);
					} catch {
						return false; // Process exited between enumeration and inspection.
					}
				});
			const old = new Set(workers());
			process.kill(pid, "SIGHUP");
			for (let attempt = 0; ; attempt++) {
				await delay(100);
				if (workers().some((child) => child && !old.has(child))) break;
				if (attempt >= 49) throw new Error("Nginx did not start a new generation");
			}
		}
	} catch (err) {
		if (previous) point("live", previous);
		else fs.unlinkSync("/data/.ha/live");
		throw err;
	}
	point("work", dir);
	active = dir;
	revision = BigInt(next);
	if (previous) {
		// Old workers may still be serving streams or resolving ACL files.
		const reap = () => {
			try {
				const draining = fs.readdirSync("/proc").some((entry) => {
					if (!/^\d+$/.test(entry)) return false;
					try {
						return fs
							.readFileSync("/proc/" + entry + "/cmdline", "utf8")
							.startsWith("nginx: worker process is shutting down");
					} catch {
						return false;
					}
				});
				if (draining) setTimeout(reap, 30000).unref();
				else discard(previous);
			} catch {
				logger.warn("HA temporary generation cleanup failed");
			}
		};
		setTimeout(reap, 5000).unref();
	}
	logger.info("Activated HA revision " + revision);
}

async function sync() {
	const pool = db();
	const head = await pool("npm_ha.state").first("revision");
	if (!head || BigInt(head.revision) < revision) throw new Error("HA history regressed");
	if (BigInt(head.revision) === revision) return;
	const row = await pool("npm_ha.state").first();
	const state = open("state:" + row.revision, row.payload);
	const dir = stage(state);
	try {
		const nextSecurity = upgradeSecurity(state.security);
		const result = await validate(dir, nextSecurity, { bypass: bypassFor(nextSecurity) });
		if (
			(await checkWriter()) !== identity ||
			(await pool("npm_ha.state").first("revision")).revision !== row.revision
		)
			throw new Error("HA state changed during validation");
		await activate(dir, row.revision);
		security = nextSecurity;
		summary = result;
	} catch (err) {
		discard(dir);
		throw err;
	}
}

// Hosts that chose to fail open are compiled without inspection while this instance's agent is unable to inspect
function bypassFor(value) {
	if (!bypassed) return undefined;
	return new Set(
		Object.keys(value.hosts)
			.filter((id) => effectiveHost(value, id).effective.fail_open)
			.map(Number),
	);
}

async function recompile() {
	const row = await db()("npm_ha.state").first();
	if (BigInt(row.revision) !== revision) return false;
	const state = open("state:" + row.revision, row.payload);
	const dir = stage(state);
	try {
		await validate(dir, security, { bypass: bypassFor(security) });
		await activate(dir, row.revision);
		return true;
	} catch (err) {
		discard(dir);
		throw err;
	}
}

const probes = createProbes({ appsec: true, status: () => null });
let unhealthy = 0;
let inspecting = false;

async function watchInspection() {
	if (!appsecEnabled) return;
	const healthy = (await probes.waf()).code === 200;
	inspecting = healthy;
	unhealthy = healthy ? 0 : unhealthy + 1;
	// The sidecar restarts inspection to change the ML model. Requests are refused for those seconds; no host loses
	// inspection over it, however it is set to fail.
	const switching = !bypassed && agentState()?.switching;
	const wanted = !switching && summary.fail_open.length > 0 && (bypassed ? !healthy : unhealthy >= 2);
	if (wanted === bypassed) return;
	bypassed = wanted;
	try {
		if (!(await recompile())) bypassed = !wanted;
		else if (wanted) logger.warn("WAF unavailable: inspection is off for hosts set to fail open");
		else logger.info("WAF available again: inspection restored");
	} catch (err) {
		bypassed = !wanted;
		throw err;
	}
}

export async function startHA() {
	identity = await checkWriter();
	unlock(identity);
	await serial(sync);
}

// The transaction lock is released by PostgreSQL on disconnect. An external CA
// action additionally needs a durable reservation that survives an uncertain commit.
async function reserveOrder() {
	const scope = transactionScope.getStore();
	if (!scope) throw new Error("Certificate operation outside HA transaction");
	if (!scope.operation) {
		const operation = randomUUID();
		try {
			await scope.pool("npm_ha.acme").insert({ operation });
		} catch (err) {
			if (err.code !== "23505") throw err;
			const message = "An earlier certificate operation is unresolved. An administrator must reconcile it first.";
			logger.warn(message);
			throw new errs.ValidationError(message);
		}
		scope.operation = operation;
	}
	await scope.trx.raw("select 1");
	return scope.operation;
}

// Leave the durable reservation in place on failure, including a timeout. Only
// the transaction committing the certificate and snapshot may remove it.
export async function withCertificateOrder(run) {
	const scope = transactionScope.getStore();
	const operation = await reserveOrder();
	await setMutationPhase(scope.trx, scope.watchdog, true);
	try {
		return await run(operation);
	} finally {
		await setMutationPhase(scope.trx, scope.watchdog, false);
	}
}

// Hosts created by this change inherit the global policy, unless that is switched off. Told apart by id, so that an
// older host whose Nginx file only now appears, because it was enabled again, keeps what it had.
async function protectNewHosts(trx, value, lastId) {
	if (!value.defaults.protect_new_hosts) return;
	const created = await trx("proxy_host").where("id", ">", lastId).where({ is_deleted: 0 }).pluck("id");
	for (const id of created) value.hosts[id] ??= protectedHost();
}

async function mutate(fn, scheduled = false) {
	const pool = db();
	let dir;
	let next;
	let nextSecurity;
	let nextSummary;
	const watchdog = mutationWatchdog((phase) => {
		logger.error(`HA ${phase} timed out; restarting backend to release the writer lock`);
		// Do not race a still-running route against a new candidate directory.
		// Exiting closes the DB sockets; s6 restarts the backend from durable state.
		process.exit(1);
	});
	watchdog.arm("configuration change");
	try {
		await pool.transaction(async (trx) => {
			await configureMutation(trx, watchdog);
			await trx.raw("SELECT pg_advisory_xact_lock(982401, 1)");
			if ((await verifySchema(trx)) !== identity) throw new Error("Wrong HA writer");
			if (scheduled) {
				const due = await trx("npm_ha.state")
					.where("renew_after", "<=", trx.fn.now())
					.update({ renew_after: trx.raw("now() + interval '1 hour'") });
				if (!due) return;
			}
			const row = await trx("npm_ha.state").first();
			if (BigInt(row.revision) < revision) throw new Error("Stale writer");
			const state = open("state:" + row.revision, row.payload);
			dir = stage(state);
			point("work", dir);
			const before = upgradeSecurity(state.security);
			const scope = { pool, trx, watchdog, security: structuredClone(before) };
			const lastId = Number((await trx("proxy_host").max("id as id").first()).id ?? 0);
			await transactionScope.run(scope, fn);
			if (scope.operation) {
				await trx("npm_ha.challenge").where({ operation: scope.operation }).delete();
				if ((await trx("npm_ha.acme").where({ operation: scope.operation }).delete()) !== 1)
					throw new Error("Lost ACME ownership");
			}
			const files = capture(dir);
			await protectNewHosts(trx, scope.security, lastId);
			if (
				JSON.stringify(files) === JSON.stringify(state.files) &&
				JSON.stringify(scope.security) === JSON.stringify(before)
			)
				return;
			nextSecurity = scope.security;
			nextSummary = await validate(dir, nextSecurity, { bypass: bypassFor(nextSecurity) });
			next = (BigInt(row.revision) + 1n).toString();
			const payload = seal("state:" + next, { keys: state.keys, files, security: nextSecurity });
			if ((await trx("npm_ha.state").where({ revision: row.revision }).update({ revision: next, payload })) !== 1)
				throw new Error("Lost revision fence");
		});
		if (next) {
			await activate(dir, next);
			security = nextSecurity;
			summary = nextSummary;
		}
	} finally {
		watchdog.clear();
		if (dir && active !== dir) {
			point("work", active);
			discard(dir);
		}
	}
}

export function reconcile(renew) {
	let checkAt = 0;
	let pruneAt = 0;
	const report = createReporter({ db, heartbeat, forgetNodes });
	const name = process.env.NPM_NODE_NAME || hostname();
	async function poll() {
		let problem = "";
		try {
			await serial(async () => {
				if (stopping || (await checkWriter()) !== identity) return;
				await sync();
				await watchInspection();
				if (Date.now() > checkAt) {
					checkAt = Date.now() + 60000;
					await mutate(renew, true);
				}
			});
		} catch (err) {
			problem = err.code || err.name;
			logger.warn(`HA writer or candidate unavailable (${problem}). Retaining active generation.`);
		}
		await report(revision, problem, { appsec: appsecEnabled, name, summary, bypassed, inspecting, wanted });
		if (Date.now() > pruneAt) {
			pruneAt = Date.now() + 3600000;
			await pruneEvents(db(), security.defaults.retention_days).catch(() => {});
			await pruneTraffic(db()).catch(() => {});
		}
		if (!stopping) timer = setTimeout(poll, 2000);
	}
	timer = setTimeout(poll, 2000);
}

export async function drain() {
	stopping = true;
	clearTimeout(timer);
	await queue;
	await db().destroy();
}

export async function management(req, res, next) {
	let send;
	let queued = false;
	const end = res.end;
	try {
		if (stopping || (await checkWriter()) !== identity) throw failed;
		const head = await db()("npm_ha.state").first("revision");
		if (BigInt(head.revision) < revision) throw failed;
		if (BigInt(head.revision) > revision) await serial(sync);
		res.setHeader("X-NPM-Revision", revision.toString());
		if (["GET", "HEAD", "OPTIONS"].includes(req.method) || (req.method === "POST" && req.path === "/tokens"))
			return next();
		// ML models are kept apart from the configuration: uploading one must not hold up configuration changes
		if (req.path === "/security/model" || req.path.startsWith("/security/model/")) return next();

		if (appsecEnabled && bypassesInspection(JSON.stringify(req.body ?? {})))
			return res.status(400).json({
				error: { code: 400, message: "Directives that disable WAF inspection are not allowed" },
			});

		// Express finishes the upstream route before the commit. Hold its response
		// until the SQL changes and the validated encrypted snapshot are durable.
		if (pending >= 32) throw failed;
		queued = true;
		pending++;
		await serial(() =>
			mutate(
				() =>
					new Promise((resolve, reject) => {
						if (res.destroyed || stopping) return reject(failed);
						res.end = (...args) => {
							send = () => end.apply(res, args);
							if (res.statusCode >= 400) reject(failed);
							else resolve();
							return res;
						};
						next();
					}),
			),
		);
	} catch (err) {
		if (err !== failed) logger.warn(`Change not saved: ${err.message}`);
		if (err !== failed || !send) {
			res.end = end;
			if (res.headersSent) return res.destroy();
			res.removeHeader("Content-Length");
			res.removeHeader("ETag");
			return res.status(503).json({ error: { code: 503, message: "HA writer or configuration unavailable" } });
		}
	} finally {
		if (queued) pending--;
	}
	res.end = end;
	if (!res.headersSent) res.setHeader("X-NPM-Revision", revision.toString());
	send();
}

export async function challenge(req, res) {
	try {
		const token = req.params.token;
		// The UI reachability test may land on any replica, not only the one that started it.
		if (token === "test-challenge") return res.type("text/plain").send("Success");
		if (!/^[a-zA-Z0-9_-]{20,256}$/.test(token)) return res.sendStatus(404);
		const row = await db()("npm_ha.challenge as c")
			.join("npm_ha.acme as a", "a.operation", "c.operation")
			.where({ token, domain: req.hostname.toLowerCase() })
			.where("expires_at", ">", db().fn.now())
			.first("proof");
		if (row) return res.type("text/plain").send(row.proof);
		return res.sendStatus(404);
	} catch {
		return res.sendStatus(503);
	}
}
