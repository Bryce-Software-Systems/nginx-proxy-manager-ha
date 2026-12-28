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
