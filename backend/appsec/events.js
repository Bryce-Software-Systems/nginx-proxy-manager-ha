// Turns the agent's JSON security events into small aggregated rows. Request contents are deliberately dropped:
// matched samples, parameter values, headers, cookies and query strings can all carry credentials.
export const clip = (value, length) =>
	String(value ?? "")
		.replace(/[^\x20-\x7e]/g, "?")
		.slice(0, length);

// No query string, and path segments that look like tokens are masked
export const maskPath = (value) =>
	clip(
		String(value ?? "")
			.split(/[?;#]/)[0]
			.replace(/[A-Za-z0-9_-]{32,}/g, "[redacted]"),
		200,
	);

// The JSON of a Security event in an agent log line, or null
export function readEvent(line) {
	const start = line.indexOf('{"eventTime"');
	if (start < 0 || !line.includes('"Security"')) return null;
	let event;
	try {
		event = JSON.parse(line.slice(start));
	} catch {
		return null;
	}
	if (event.eventAudience !== "Security" || !event.eventData?.securityAction) return null;
	return event;
}

export function parseEvent(line) {
	const event = readEvent(line);
	if (!event) return null;
	const data = event.eventData;
	return {
		time: new Date(`${String(event.eventTime).replace(/Z?$/, "Z")}`),
		// Clients such as Docker name the port in the Host header. Events are counted per domain.
		host: clip(String(data.httpHostName ?? "").replace(/:\d+$/, ""), 253),
		action: clip(data.securityAction, 20),
		incident: clip(data.waapIncidentType ?? data.incidentType ?? event.eventName, 80),
		severity: clip(event.eventSeverity, 20),
		confidence: clip(data.eventConfidence ?? event.eventConfidence, 20),
		source_ip: clip(data.sourceIP, 64),
		method: clip(data.httpMethod, 10),
		path: maskPath(data.httpUriPath),
		matched: clip([data.matchedLocation, data.matchedParameter].filter(Boolean).join(": "), 120),
	};
}

// Written to a host's error log by the attachment module for a request it could not inspect. This is not a detected
// attack. Anchored to the start of the line: everything after it, the request line included, comes from the client.
const failure =
	/^(\d{4})\/(\d\d)\/(\d\d) (\d\d:\d\d:\d\d) \[warn\] \d+#\d+: \*\d+ npm-inspection-failure reason=([a-z-]+) action=(allowed|blocked) phase=([a-z_]+) elapsed_ms=(\d+) timeout_ms=(\d+), client: ([^,]+), server: ([^,]*), request: "([A-Z]+) ([^" ]*)/;

export function parseFailure(line) {
	const match = failure.exec(line);
	if (!match) return null;
	const [, year, month, day, time, reason, action, phase, elapsed, timeout, client, server, method, uri] = match;
	return {
		// Nginx writes local time
		time: new Date(`${year}-${month}-${day}T${time}`),
		host: clip(server, 253),
		action: action === "blocked" ? "InspectionBlocked" : "InspectionAllowed",
		incident: clip(`${reason}: ${phase}`, 80),
		severity: "",
		confidence: "",
		source_ip: clip(client, 64),
		method: clip(method, 10),
		path: maskPath(uri),
		matched: Number(timeout) ? `${elapsed} of ${timeout} ms` : "",
	};
}

const fields = ["host", "action", "incident", "severity", "confidence", "source_ip", "method", "path", "matched"];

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
