// Collects what the learning statistics are built from and keeps the tuning service's results. Request contents are
// never stored: only the fields named here leave an event.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import { clip, maskPath, readEvent } from "./events.js";

const interval = "10 minutes";
const retentionDays = 35;
const bufferLimit = 5000;

const time = (value) => new Date(`${String(value).replace(/Z?$/, "Z")}`);
// The format the agent writes and the tuning queries compare as text
const stamp = (date) => date.toISOString().slice(0, -1);

// Source identifiers can be configured to be a header or cookie value, which may be a credential
const source = (value) => {
	const text = String(value ?? "");
	return !text || isIP(text) ? text : createHash("sha256").update(text).digest("hex").slice(0, 16);
};

// The agent's counters. It names them reservedNgenA to J, with a meaning per report.
const reports = {
	"WAAP telemetry": {
		A: "requests",
		C: "forced",
		D: "blocked",
		E: "blocked_api",
		F: "blocked_bot",
		G: "threat_info",
		H: "threat_low",
		I: "threat_medium",
		J: "threat_high",
	},
	"WAAP traffic telemetry": { G: "response_2xx", H: "response_4xx", I: "response_5xx" },
};

export function readReports(body) {
	let data;
	try {
		data = JSON.parse(body.toString("utf8"));
	} catch {
		return [];
	}
	const logs = Array.isArray(data?.logs) ? data.logs.map((item) => item?.log) : [data?.log ?? data];
	return logs.flatMap((log) => {
		const names = Object.hasOwn(reports, log?.eventName) ? reports[log.eventName] : null;
		const fields = { ...log?.eventSource, ...log?.eventData };
		const at = time(log?.eventTime);
		const asset = clip(fields.assetId, 253);
		if (!names || !asset || Number.isNaN(at.getTime())) return [];
		const count = (letter) => {
			const value = Number(fields[`reservedNgen${letter}`]);
			return Number.isInteger(value) && value >= 0 && value < 2 ** 31 ? value : 0;
		};
		const counters = Object.fromEntries(Object.entries(names).map(([letter, name]) => [name, count(letter)]));
		// The tuning service reads only the main report
		const row =
			log.eventName === "WAAP telemetry"
				? {
						eventtime: stamp(at),
						eventname: log.eventName,
						assetid: asset,
						assetname: clip(fields.assetName || asset, 253),
						...Object.fromEntries(
							[..."ABCDEFGHIJ"].map((letter) => [`reservedngen${letter.toLowerCase()}`, count(letter)]),
						),
					}
				: null;
		return [{ time: at, asset, counters, row }];
	});
}

// What the tuning service needs of one detection
export function detectionRow(line) {
	const event = readEvent(line);
	if (!event) return null;
	const data = event.eventData;
	const at = time(event.eventTime);
	const asset = clip(data.assetId, 253);
	if (!asset || Number.isNaN(at.getTime())) return null;
	const logindex = Number(data.logIndex);
	return {
		eventtime: stamp(at),
		eventname: clip(event.eventName, 80),
		eventseverity: clip(event.eventSeverity, 20),
		eventconfidence: clip(data.eventConfidence ?? event.eventConfidence, 20),
		assetid: asset,
		assetname: clip(data.assetName || asset, 253),
		logindex: Number.isInteger(logindex) && logindex >= 0 && logindex < 2 ** 31 ? logindex : null,
		practicesubtype: clip(data.practiceSubType, 40),
		httpsourceid: clip(source(data.httpSourceId || data.sourceIP), 64),
		httpuripath: maskPath(data.httpUriPath),
		matchedparameter: clip(data.matchedParameter, 100),
		matchedsample: "",
		waapincidenttype: clip(data.waapIncidentType, 80),
		securityaction: clip(data.securityAction, 20),
	};
}

export function createTraffic({ query, node, now = () => new Date() }) {
	let counters = new Map();
	const add = (at, asset, metric, value) => {
		const bucket = new Date(at);
		bucket.setUTCMinutes(0, 0, 0);
		const key = JSON.stringify([bucket.toISOString(), asset, metric]);
		if (counters.has(key) || counters.size < bufferLimit) counters.set(key, (counters.get(key) ?? 0) + value);
	};
	return {
		report({ time: at, asset, counters: values }) {
			for (const [metric, value] of Object.entries(values)) add(at, asset, metric, value);
		},
		detection(row) {
			const level = row.eventconfidence.toLowerCase().replace("very ", "");
			if (["low", "medium", "high"].includes(level))
				add(time(row.eventtime), row.assetid, `confidence_${level}`, 1);
		},
		failure({ time: at, host, action }) {
			if (Number.isNaN(at.getTime())) return;
			add(at, host, action === "InspectionBlocked" ? "failures_blocked" : "failures_allowed", 1);
		},
		async flush() {
			// Marks the hours this replica was collecting, so that none can be told apart from unknown
			add(now(), "", "collector", 1);
			const batch = counters;
			counters = new Map();
			const values = [];
			const tuples = [...batch].map(([key, value]) => {
				const [bucket, asset, metric] = JSON.parse(key);
				const start = values.length;
				values.push(bucket, node, asset, metric, value);
				return `($${start + 1},$${start + 2},$${start + 3},$${start + 4},$${start + 5})`;
			});
			try {
				await query(
					`INSERT INTO npm_ha.traffic (bucket, node, asset, metric, value) VALUES ${tuples.join(",")}
					ON CONFLICT (bucket, node, asset, metric) DO UPDATE SET value = npm_ha.traffic.value + excluded.value`,
					values,
				);
			} catch (err) {
				for (const [key, value] of batch) counters.set(key, (counters.get(key) ?? 0) + value);
				throw err;
			}
		},
	};
}

// The table the tuning service queries, as its own schema file describes it
export function tableStatement(schema) {
	const columns = schema.schema.fields.map(({ name, type, mode }) => {
		if (!/^\w+$/.test(name) || !/^\w+$/.test(type)) throw new Error("Unexpected tuning table schema");
		return `${name} ${type}${mode === "REPEATED" ? "[]" : ""}`;
	});
	return `CREATE TABLE IF NOT EXISTS appsec (${columns.join(", ")}) PARTITION BY RANGE (eventtime)`;
}

const day = 86400000;
const date = (ms) => new Date(ms).toISOString().slice(0, 10);
// Named after the day it ends on, as the tuning service names them
export function partition(of) {
	const from = date(of);
	const to = date(Date.parse(from) + day);
	return { name: `appsec_${to.replaceAll("-", "_")}`, from, to };
}

export function createLearning({ query, node, tuning, log }) {
	let rows = [];
	let tenant = "";
	let ready = false;
	const partitions = new Set();

	async function prepare(days) {
		if (!ready) {
			const schema = JSON.parse(readFileSync("/smartsync-tuning/configs/tableSchema.json", "utf8"));
			await tuning.query(tableStatement(schema));
			ready = true;
		}
		for (const of of days) {
			const { name, from, to } = partition(of);
			if (partitions.has(name)) continue;
			await tuning.query(
				`CREATE TABLE IF NOT EXISTS ${name} PARTITION OF appsec FOR VALUES FROM ('${from}') TO ('${to}')`,
			);
			partitions.add(name);
		}
	}

	return {
		add(row) {
			if (tuning.enabled && row && rows.length < bufferLimit) rows.push({ ...row, agentid: node });
		},
		seen(value) {
			if (value) tenant = clip(value, 128);
		},
		async flush() {
			if (tenant) await query("UPDATE npm_ha.learning_run SET tenant = $1 WHERE tenant <> $1", [tenant]);
			// Rows older than the retention would recreate partitions that were just dropped
			const oldest = date(Date.now() - retentionDays * day);
			const batch = rows.filter((row) => row.eventtime >= oldest);
			rows = [];
			if (!batch.length) return;
			try {
				await prepare(new Set(batch.map((row) => Date.parse(row.eventtime.slice(0, 10)))));
				for (let from = 0; from < batch.length; from += 200) {
					const part = batch.slice(from, from + 200);
					const columns = [...new Set(part.flatMap(Object.keys))];
					const values = [];
					const tuples = part.map((row) => {
						const start = values.length;
						values.push(...columns.map((column) => row[column] ?? null));
						return `(${columns.map((_, i) => `$${start + i + 1}`).join(",")})`;
					});
					await tuning.query(`INSERT INTO appsec (${columns.join(",")}) VALUES ${tuples.join(",")}`, values);
				}
			} catch (err) {
				rows = batch.concat(rows).slice(0, bufferLimit);
				throw err;
			}
		},
		// One replica at a time, at most every ten minutes, over what all of them recorded
		async compute(assets, policy) {
			if (!tuning.enabled || !assets.length) return;
			const {
				rows: [claim],
			} = await query(
				`UPDATE npm_ha.learning_run SET claimed_at = now()
				WHERE claimed_at < now() - interval '${interval}' RETURNING tenant`,
			);
			if (!claim) return;
			try {
				await prepare([Date.now()]);
				const results = await tuning.run({ assets, tenant: claim.tenant, policy });
				for (const { asset, statistics, suggestions } of results) {
					await query(
						`INSERT INTO npm_ha.learning (asset, statistics, suggestions, computed_at)
						VALUES ($1, $2, $3, now()) ON CONFLICT (asset) DO UPDATE SET statistics = excluded.statistics,
						suggestions = excluded.suggestions, computed_at = excluded.computed_at`,
						[asset, JSON.stringify(statistics), JSON.stringify(suggestions)],
					);
				}
				const failed = assets.length - results.length;
				await query("UPDATE npm_ha.learning_run SET completed_at = now(), error = $1", [
					failed ? `No result for ${failed} of ${assets.length} applications` : "",
				]);
			} catch (err) {
				await query("UPDATE npm_ha.learning_run SET error = $1", [clip(err.code || err.message, 200)]);
				log(`Learning statistics unavailable (${err.code || err.message})`);
			}
		},
		async prune() {
			await query("DELETE FROM npm_ha.learning WHERE computed_at < now() - interval '7 days'");
			if (!tuning.enabled) return;
			const limit = partition(Date.now() - retentionDays * day).name;
			const { rows: found } = await tuning.query(
				"SELECT inhrelid::regclass::text AS name FROM pg_inherits WHERE inhparent = to_regclass('appsec')",
			);
			for (const { name } of found) {
				if (!/^appsec_\d{4}_\d\d_\d\d$/.test(name) || name >= limit) continue;
				await tuning.query(`DROP TABLE IF EXISTS ${name}`);
				partitions.delete(name);
			}
		},
	};
}
