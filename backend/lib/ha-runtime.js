import { randomUUID } from "node:crypto";
import fs from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import db, { transactionScope } from "../db.js";
import { global as logger } from "../logger.js";
import errs from "./error.js";
import { appsecEnabled } from "./ha.js";
import { forgetNodes, heartbeat } from "./ha-appsec.js";
import { open, seal, unlock } from "./ha-crypto.js";
import { capture, discard, point, stage, validate } from "./ha-files.js";
import { bypassesInspection } from "./ha-nginx.js";
import { checkWriter, verifySchema } from "./ha-schema.js";
import { createReporter } from "./ha-status.js";

let identity;
let revision = 0n;
let active;
let queue = Promise.resolve();
let stopping = false;
let pending = 0;
let timer;
const failed = new Error("Request rejected");

function serial(fn) {
	const result = queue.then(fn);
	queue = result.catch(() => {});
	return result;
}

async function activate(dir, next) {
	const previous = active;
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
		await validate(dir);
		if (
			(await checkWriter()) !== identity ||
			(await pool("npm_ha.state").first("revision")).revision !== row.revision
		)
			throw new Error("HA state changed during validation");
		await activate(dir, row.revision);
	} catch (err) {
		discard(dir);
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
export async function reserveOrder() {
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

async function mutate(fn, scheduled = false) {
	const pool = db();
	let dir;
	let next;
	try {
		await pool.transaction(async (trx) => {
			await trx.raw("SET LOCAL lock_timeout = '8s'");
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
			const scope = { pool, trx };
			await transactionScope.run(scope, fn);
			if (scope.operation) {
				await trx("npm_ha.challenge").where({ operation: scope.operation }).delete();
				if ((await trx("npm_ha.acme").where({ operation: scope.operation }).delete()) !== 1)
					throw new Error("Lost ACME ownership");
			}
			const files = capture(dir);
			if (JSON.stringify(files) === JSON.stringify(state.files)) return;
			await validate(dir);
			next = (BigInt(row.revision) + 1n).toString();
			const payload = seal("state:" + next, { keys: state.keys, files });
			if ((await trx("npm_ha.state").where({ revision: row.revision }).update({ revision: next, payload })) !== 1)
				throw new Error("Lost revision fence");
		});
		if (next) await activate(dir, next);
	} finally {
		if (dir && active !== dir) {
			point("work", active);
			discard(dir);
		}
	}
}

export function reconcile(renew) {
	let checkAt = 0;
	const report = createReporter({ db, heartbeat, forgetNodes });
	async function poll() {
		let problem = "";
		try {
			await serial(async () => {
				if (stopping || (await checkWriter()) !== identity) return;
				await sync();
				if (Date.now() > checkAt) {
					checkAt = Date.now() + 60000;
					await mutate(renew, true);
				}
			});
		} catch (err) {
			problem = err.code || err.name;
			logger.warn(`HA writer or candidate unavailable (${problem}). Retaining active generation.`);
		}
		await report(revision, problem);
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
