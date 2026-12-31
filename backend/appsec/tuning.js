// Runs the official open-appsec tuning service, which alone computes learning levels, recommendations and tuning
// suggestions. It has no authentication, so its API is kept on loopback, and it only runs while it is being asked, gets
// no database password and can change nothing in learning storage but its own summaries.
import { spawn } from "node:child_process";
import { randomBytes, randomInt } from "node:crypto";
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { secret } from "../lib/ha.js";
import { createProxy } from "./pg-proxy.js";
import { createStore } from "./store.js";

const install = "/smartsync-tuning";
const launcher = "/usr/local/bin/loopback-only";
const workDirectory = "/run/npm-appsec/tuning";
const nobody = 65534;

// The tuning database has a role of its own, which owns that database and has nothing to do with the application's
export function tuningDatabase(env, main) {
	const database = env.NPM_APPSEC_TUNING_DB;
	if (!database) return null;
	if (!/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(database) || database === main.name)
		throw new Error("NPM_APPSEC_TUNING_DB must name a database of its own");
	const user = env.NPM_APPSEC_TUNING_USER || "npm_tuning";
	if (user === main.user) throw new Error("NPM_APPSEC_TUNING_USER must not be the application's database role");
	const password = secret(env, "NPM_APPSEC_TUNING_PASSWORD");
	if (!password) throw new Error("NPM_APPSEC_TUNING_DB requires NPM_APPSEC_TUNING_PASSWORD");
	return { database, user, password };
}

export const summaryOnly = (key) => /^svc\/[0-9a-f]+\/attributes\.data$/.test(key);

// Edited as text: rewriting the YAML would turn numbers such as 10.0 into integers, which the service crashes on
export function serviceConfig(text, port) {
	const set = (source, section, key, value) => {
		const line = new RegExp(`^(${section}:\\n(?:[ \\t]+.*\\n)*?[ \\t]+${key}:)[^\\n]*`, "m");
		if (!line.test(source)) throw new Error("Unexpected tuning service configuration");
		return source.replace(line, `$1 ${value}`);
	};
	let out = set(text, "server", "port", port);
	out = set(out, "log", "level", "error");
	return set(out, "policy", "path", JSON.stringify(`${workDirectory}/local_policy.yaml`));
}

// The fields shown, with nothing assumed for those the service leaves out
export function readStatistics(value) {
	const number = (item) => (Number.isFinite(item) ? item : null);
	const text = (item) => (typeof item === "string" && item ? item.slice(0, 500) : null);
	const known = Number(value?.readiness) > 0;
	const count = (item) => (known ? number(item) : null);
	return {
		status: text(value?.status),
		learning_level: known ? text(value.readinessDisplayName) : null,
		next_level: known ? text(value.readinessToolTip) : null,
		recommendation: known ? text(value.recommendationDisplayName) : null,
		recommendation_detail: known ? text(value.recommendationToolTip) : null,
		total_requests: count(value?.totalRequests),
		critical_requests: count(value?.criticalRequests),
		high_requests: count(value?.highRequests),
		legitimate_requests: count(value?.legitimateRequests),
		malicious_requests: count(value?.maliciousRequests),
		unique_sources: count(value?.uniqueSources),
		unique_urls: count(value?.uniqueUrls),
		elapsed: known ? text(value.elapsedTime) : null,
	};
}

export function readSuggestions(value) {
	const events = Array.isArray(value?.tuningEvents) ? value.tuningEvents : [];
	return events
		.filter((item) => item?.decision === "undecided" && item.eventTitle)
		.slice(0, 50)
		.map((item) => {
			const metric = (name) => Number(item.metrics?.find((m) => m.metric === name)?.count) || 0;
			return {
				type: String(item.eventType).slice(0, 40),
				title: String(item.eventTitle).slice(0, 200),
				severity: String(item.severity).slice(0, 20),
				attack_types: (item.attackTypes ?? []).slice(0, 10).map((name) => String(name).slice(0, 80)),
				events: metric("events"),
				sources: metric("sources"),
				urls: metric("urls"),
			};
		});
}

const listen = (server) =>
	new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => resolve(server.address().port));
	});

export function createTuning({ env, options, log, storageQuery }) {
	let own = null;
	try {
		own = tuningDatabase(env, options);
	} catch (err) {
		log(err.message);
	}
	if (!own) return { enabled: false };
	const connection = {
		host: options.host,
		port: options.port,
		...own,
		ssl: options.ssl,
		connectionTimeoutMillis: options.connectionTimeoutMillis,
	};
	const pool = new pg.Pool({ ...connection, max: 2, query_timeout: 30000 });
	pool.on("error", (err) => log(`Tuning database connection lost (${err.code || err.name})`));
	let restricted = false;
	const query = async (text, values) => {
		if (!restricted) {
			const {
				rows: [role],
			} = await pool.query(
				`SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls AS elevated
				FROM pg_roles WHERE rolname = current_user`,
			);
			if (role.elevated) throw new Error("The tuning database role must not be an elevated role");
			restricted = true;
		}
		return pool.query(text, values);
	};

	// The working directory is rebuilt for every run. Root owns it; the service only reads it.
	function prepare(port, policy) {
		rmSync(workDirectory, { recursive: true, force: true });
		mkdirSync(`${workDirectory}/configs`, { recursive: true });
		for (const directory of [workDirectory, `${workDirectory}/configs`]) chmodSync(directory, 0o755);
		for (const file of ["error-responses.json", "tableSchema.json"])
			copyFileSync(`${install}/configs/${file}`, `${workDirectory}/configs/${file}`);
		const config = readFileSync(`${install}/configs/bootstrapConfig.yaml`, "utf8");
		writeFileSync(`${workDirectory}/configs/bootstrapConfig.yaml`, serviceConfig(config, port), { mode: 0o644 });
		writeFileSync(`${workDirectory}/local_policy.yaml`, policy, { mode: 0o644 });
	}

	async function run({ assets, tenant, policy }) {
		// Both are on loopback and only there while the service runs
		const token = randomBytes(24).toString("hex");
		const proxy = createProxy(connection, token);
		const store = createStore({ query: storageQuery, writable: summaryOnly, log });
		const sockets = new Set();
		for (const server of [proxy, store])
			server.on("connection", (socket) => {
				sockets.add(socket);
				socket.on("close", () => sockets.delete(socket));
			});
		const [proxyPort, storePort] = await Promise.all([listen(proxy), listen(store)]);
		const port = randomInt(20000, 30000);
		prepare(port, policy);
		const child = spawn(launcher, [`${install}/app`], {
			cwd: workDirectory,
			// Its output names the database connection, so none of it is kept
			stdio: "ignore",
			uid: nobody,
			gid: nobody,
			env: {
				SHARED_STORAGE_HOST: `127.0.0.1:${storePort}`,
				QUERY_DB_HOST: "127.0.0.1",
				QUERY_DB_PORT: String(proxyPort),
				QUERY_DB_USER: "npm",
				QUERY_DB_PASSWORD: token,
			},
		});
		// Never leave it listening behind a sidecar that was told to stop
		const stop = () => {
			child.kill("SIGKILL");
			process.exit(0);
		};
		process.once("SIGTERM", stop);
		let exited = false;
		child.on("error", () => {
			exited = true;
		});
		child.on("exit", () => {
			exited = true;
		});
		const api = async (path, init = {}) =>
			fetch(`http://127.0.0.1:${port}${path}`, {
				...init,
				headers: { "x-tenant-id": tenant },
				signal: AbortSignal.timeout(30000),
			});
		try {
			for (let attempt = 0; ; attempt++) {
				if (exited || attempt > 50) throw new Error("The tuning service did not start");
				if (
					await api("/health/ready").then(
						(res) => res.ok,
						() => false,
					)
				)
					break;
				await delay(200);
			}
			const results = [];
			const deadline = Date.now() + 120000;
			for (const asset of assets) {
				if (Date.now() > deadline || exited) break;
				const id = encodeURIComponent(asset);
				const processed = await api("/api/v2/process-table", {
					method: "POST",
					body: JSON.stringify([{ mgmtId: asset, intelligenceId: "" }]),
				});
				if (!processed.ok) continue;
				const statistics = await api(`/api/v2/assets/${id}/statistics`);
				if (!statistics.ok) continue;
				// Not found means there is nothing to review
				const suggestions = await api(`/api/v2/assets/${id}/tuning`);
				results.push({
					asset,
					statistics: readStatistics((await statistics.json()).statistics),
					suggestions: suggestions.ok ? readSuggestions(await suggestions.json()) : [],
				});
			}
			return results;
		} finally {
			process.off("SIGTERM", stop);
			child.kill("SIGKILL");
			proxy.close();
			store.close();
			for (const socket of sockets) socket.destroy();
		}
	}

	return { enabled: true, query, run };
}
