// Database side of security status and events. Security settings themselves are part of the configuration snapshot.
export const heartbeat = (knex, node) =>
	knex("npm_ha.node")
		.insert({ ...node, seen_at: knex.fn.now() })
		.onConflict(["name", "kind"])
		.merge();

export async function nodeStatus(knex) {
	// Containers that were replaced stop reporting. Keep their rows for a day, list recent ones.
	const rows = await knex("npm_ha.node")
		.whereRaw("seen_at > now() - interval '1 hour'")
		.select("*", knex.raw("extract(epoch from now() - seen_at)::int as age"))
		.orderBy(["kind", "name"]);
	return rows.map(({ name, kind, revision, healthy, detail, age }) => {
		const agent = kind === "appsec" ? agentDetail(detail) : null;
		return {
			name,
			kind,
			revision: String(revision),
			healthy: healthy && age < 60,
			detail: agent ? agent.error : detail,
			seconds_since_seen: age,
			...(agent ? { hosts: agent.hosts } : {}),
		};
	});
}

function agentDetail(detail) {
	try {
		const { error = "", hosts = {} } = JSON.parse(detail);
		return { error, hosts };
	} catch {
		return { error: detail, hosts: {} };
	}
}

// Whether a host's settings are in force, replica by replica. A replica that stopped reporting may still be serving
// traffic with older settings, so it counts as unconfirmed.
export function deployment(nodes, { id, revision, fingerprint }) {
	const proxies = nodes.filter((node) => node.kind === "npm");
	const pending = proxies
		.filter((node) => {
			if (node.seconds_since_seen >= 60 || BigInt(node.revision) < revision) return true;
			if (!fingerprint) return false;
			const agent = nodes.find((item) => item.kind === "appsec" && item.name === node.name);
			return agent?.hosts?.[id] !== fingerprint;
		})
		.map((node) => node.name);
	return { replicas: proxies.length, active: proxies.length - pending.length, pending };
}

export const forgetNodes = (knex) => knex("npm_ha.node").whereRaw("seen_at < now() - interval '1 day'").delete();

export const pruneEvents = (knex, days) =>
	knex("npm_ha.security_event").whereRaw("time < now() - make_interval(days => ?)", [days]).delete();

export async function recentEvents(knex, { host, action, limit = 100 }) {
	const query = knex("npm_ha.security_event").orderBy("time", "desc").orderBy("id", "desc").limit(limit);
	if (host) query.where({ host });
	if (action) query.where({ action });
	return (await query).map(({ id, ...row }) => ({ ...row, id: Number(id), time: row.time.toISOString() }));
}

export async function eventSummary(knex) {
	const rows = await knex("npm_ha.security_event")
		.whereRaw("time > now() - interval '24 hours'")
		.select("host", "action")
		.sum({ total: "count" })
		.groupBy("host", "action");
	return rows.map(({ host, action, total }) => ({ host, action, total: Number(total) }));
}

export const statisticsWindows = { "24h": 24, "7d": 168, "30d": 720 };
// Older than this, a learning result no longer describes the application
const staleSeconds = 3600;

export const pruneTraffic = (knex) => knex("npm_ha.traffic").whereRaw("bucket < now() - interval '31 days'").delete();

export async function trafficData(knex, window) {
	const hours = statisticsWindows[window];
	const since = () => knex("npm_ha.traffic").whereRaw("bucket > now() - make_interval(hours => ?)", [hours]);
	const counters = await since()
		.whereNot("metric", "collector")
		.select("asset", "metric")
		.sum({ total: "value" })
		.groupBy("asset", "metric");
	const replicas = await since()
		.where({ metric: "collector" })
		.select("node", knex.raw("count(distinct bucket)::int as hours"), knex.raw("min(bucket) as since"))
		.groupBy("node")
		.orderBy("node");
	const learning = await knex("npm_ha.learning").select(
		"*",
		knex.raw("extract(epoch from now() - computed_at)::int as age"),
	);
	const run = await knex("npm_ha.learning_run").first("completed_at", "error");
	return {
		counters,
		replicas: replicas.map((row) => ({ name: row.node, hours: row.hours, since: row.since.toISOString() })),
		learning: learning.map((row) => ({
			asset: row.asset,
			statistics: row.statistics,
			suggestions: row.suggestions,
			computed_at: row.computed_at.toISOString(),
			stale: row.age > staleSeconds,
		})),
		run: { completed_at: run?.completed_at?.toISOString() ?? null, error: run?.error ?? "" },
	};
}

const threatLevels = ["info", "low", "medium", "high"];
const confidenceLevels = ["low", "medium", "high"];

// Figures for a set of counters. null means unknown: nothing reported it, which is not the same as none.
export function summarise(counters, covered) {
	const totals = new Map();
	for (const { metric, total } of counters) totals.set(metric, (totals.get(metric) ?? 0) + Number(total));
	const reported = totals.has("requests");
	const get = (metric) => (reported ? (totals.get(metric) ?? 0) : null);
	const collected = (metric) => (covered || totals.has(metric) ? (totals.get(metric) ?? 0) : null);
	const requests = get("requests");
	const threats = reported ? Object.fromEntries(threatLevels.map((level) => [level, get(`threat_${level}`)])) : null;
	const detected = threats ? threats.low + threats.medium + threats.high : 0;
	return {
		requests,
		threats,
		threat_percent: requests ? Math.round((detected / requests) * 10000) / 100 : null,
		blocked: get("blocked"),
		responses: totals.has("response_2xx")
			? {
					ok: totals.get("response_2xx"),
					client_error: totals.get("response_4xx") ?? 0,
					server_error: totals.get("response_5xx") ?? 0,
				}
			: null,
		confidence: covered
			? Object.fromEntries(confidenceLevels.map((level) => [level, totals.get(`confidence_${level}`) ?? 0]))
			: null,
		failures_blocked: collected("failures_blocked"),
		failures_allowed: collected("failures_allowed"),
	};
}

// One application per domain. `hosts` carry id, domain_names, protected and mode.
export function applicationStatistics(data, hosts, { canary }) {
	const covered = data.replicas.length > 0;
	const counters = data.counters.filter((row) => row.asset !== canary);
	const lower = (value) => value.toLowerCase();
	return {
		totals: summarise(counters, covered),
		apps: hosts.flatMap((host) =>
			host.domain_names.map((domain) => {
				const learning = host.protected
					? data.learning.find((row) => lower(row.asset) === lower(domain))
					: undefined;
				const ready = learning && !learning.stale ? learning.statistics : null;
				return {
					host_id: host.id,
					domain,
					protected: host.protected,
					mode: host.mode,
					...summarise(
						counters.filter((row) => lower(row.asset) === lower(domain)),
						covered && host.protected,
					),
					learning: learning
						? {
								statistics: learning.statistics,
								suggestions: learning.suggestions,
								computed_at: learning.computed_at,
								stale: learning.stale,
							}
						: null,
					// Only open-appsec's own recommendation decides this, never the absence of detections
					switch_to_prevent:
						host.protected && host.mode === "detect" && /^prevent /i.test(ready?.recommendation ?? ""),
				};
			}),
		),
	};
}
