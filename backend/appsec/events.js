// Turns the agent's JSON security events into small aggregated rows. Request contents are deliberately dropped:
// matched samples, parameter values, headers, cookies and query strings can all carry credentials.
const clip = (value, length) =>
	String(value ?? "")
		.replace(/[^\x20-\x7e]/g, "?")
		.slice(0, length);

export function parseEvent(line) {
	const start = line.indexOf('{"eventTime"');
	if (start < 0 || !line.includes('"Security"')) return null;
	let event;
	try {
		event = JSON.parse(line.slice(start));
	} catch {
		return null;
	}
	const data = event.eventData ?? {};
	if (event.eventAudience !== "Security" || !data.securityAction) return null;
	const path = String(data.httpUriPath ?? "").split(/[?;#]/)[0];
	return {
		time: new Date(`${String(event.eventTime).replace(/Z?$/, "Z")}`),
		host: clip(data.httpHostName, 253),
		action: clip(data.securityAction, 20),
		incident: clip(data.waapIncidentType ?? data.incidentType ?? event.eventName, 80),
		severity: clip(event.eventSeverity, 20),
		source_ip: clip(data.sourceIP, 64),
		method: clip(data.httpMethod, 10),
		// Path segments that look like tokens are masked
		path: clip(path.replace(/[A-Za-z0-9_-]{32,}/g, "[redacted]"), 200),
		matched: clip([data.matchedLocation, data.matchedParameter].filter(Boolean).join(": "), 120),
	};
}

const fields = ["host", "action", "incident", "severity", "source_ip", "method", "path", "matched"];

// Bounded buffer: identical events within one batch are counted, and a flood of distinct ones is cut off.
export function createBuffer(limit = 1000) {
	let rows = new Map();
	let dropped = 0;
	return {
		add(event) {
			if (!event || Number.isNaN(event.time.getTime())) return;
			const key = JSON.stringify(fields.map((field) => event[field]));
			const row = rows.get(key);
			if (row) row.count++;
			else if (rows.size < limit) rows.set(key, { ...event, count: 1 });
			else dropped++;
		},
		take() {
			const batch = { rows: [...rows.values()], dropped };
			rows = new Map();
			dropped = 0;
			return batch;
		},
		// Put a batch back after a failed write, as far as the limit allows
		restore(batch) {
			for (const row of batch) {
				const key = JSON.stringify(fields.map((field) => row[field]));
				const current = rows.get(key);
				if (current) current.count += row.count;
				else if (rows.size < limit) rows.set(key, row);
				else dropped += row.count;
			}
			return dropped;
		},
	};
}
