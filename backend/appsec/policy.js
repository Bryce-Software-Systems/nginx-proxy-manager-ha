// open-appsec local policy (v1beta1): validation of the base policy and generation of the policy an instance applies.
import { dump, load } from "js-yaml";

export const canaryHost = "npm-appsec-canary";
export const policyLimit = 256 * 1024;

export class PolicyError extends Error {}

// Generated policy files carry the configuration revision they were built from in a leading comment
export const policyHeader = (revision) => `# npm-revision: ${revision}\n`;
export const hostsHeader = (fingerprints) => `# npm-hosts: ${JSON.stringify(fingerprints)}\n`;
export function policyHosts(text) {
	try {
		return JSON.parse(/^# npm-hosts: (\{.*\})$/m.exec(text)[1]);
	} catch {
		return {};
	}
}
// Domains the generated policy inspects. open-appsec names each application after its domain.
export function policyAssets(text) {
	try {
		const rules = load(text).policies["specific-rules"] ?? [];
		return rules.filter((rule) => String(rule.name).startsWith("npm-host-")).map((rule) => rule.host);
	} catch {
		return [];
	}
}
export const policyRevision = (text) => /^# npm-revision: (\d+)$/m.exec(text)?.[1] ?? "0";

const modes = ["prevent", "detect", "prevent-learn", "detect-learn", "inactive", "as-top-level", "inherited"];

export const defaultPolicy = `# open-appsec local policy. Logs go to the agent container's output.
policies:
  default:
    mode: prevent-learn
    practices:
      - webapp-default-practice
    triggers:
      - appsec-default-log-trigger
    custom-response: appsec-default-web-user-response
  specific-rules: []
practices:
  - name: webapp-default-practice
    web-attacks:
      override-mode: prevent-learn
      minimum-confidence: high
log-triggers:
  - name: appsec-default-log-trigger
    access-control-logging:
      allow-events: false
      drop-events: true
    appsec-logging:
      detect-events: true
      prevent-events: true
      all-web-requests: false
    log-destination:
      cloud: false
      stdout:
        format: json
custom-responses:
  - name: appsec-default-web-user-response
    mode: response-code-only
    http-response-code: 403
`;

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const list = (value, name) => {
	if (value === undefined || value === null) return [];
	if (!Array.isArray(value)) throw new PolicyError(`${name} must be a list`);
	return value;
};

export function parsePolicy(text) {
	if (typeof text !== "string" || !text.trim()) throw new PolicyError("Policy is empty");
	if (Buffer.byteLength(text) > policyLimit) throw new PolicyError("Policy is larger than 256 KiB");
	let doc;
	try {
		doc = load(text);
	} catch (err) {
		throw new PolicyError(`Invalid YAML: ${err.reason || "syntax error"}`);
	}
	if (!isObject(doc) || !isObject(doc.policies) || !isObject(doc.policies.default))
		throw new PolicyError("Policy requires policies.default");
	if (doc.apiVersion === "v1beta2") throw new PolicyError("Only the v1beta1 policy format is supported");
	const names = (key) =>
		new Set(
			list(doc[key], key).map((item) => {
				if (!isObject(item) || typeof item.name !== "string" || !item.name)
					throw new PolicyError(`Every entry in ${key} requires a name`);
				if (item.name.startsWith("npm-")) throw new PolicyError("Names starting with npm- are reserved");
				return item.name;
			}),
		);
	const practices = names("practices");
	const triggers = names("log-triggers");
	const responses = names("custom-responses");
	names("exceptions");
	const rules = [
		["policies.default", doc.policies.default],
		...list(doc.policies["specific-rules"], "specific-rules").map((rule, i) => [`specific-rules[${i}]`, rule]),
	];
	for (const [where, rule] of rules) {
		if (!isObject(rule)) throw new PolicyError(`${where} must be a mapping`);
		if (rule.mode !== undefined && !modes.includes(rule.mode))
			throw new PolicyError(`${where}.mode is not a known mode`);
		if (where !== "policies.default" && (typeof rule.host !== "string" || !rule.host))
			throw new PolicyError(`${where} requires a host`);
		if (rule.host?.startsWith(canaryHost)) throw new PolicyError(`The host ${canaryHost} is reserved`);
		for (const name of list(rule.practices, `${where}.practices`))
			if (!practices.has(name)) throw new PolicyError(`${where} refers to an unknown practice`);
		for (const name of list(rule.triggers, `${where}.triggers`))
			if (name && !triggers.has(name)) throw new PolicyError(`${where} refers to an unknown log trigger`);
		const response = rule["custom-response"];
		if (response && !responses.has(response)) throw new PolicyError(`${where} refers to an unknown response`);
	}
	// Rate limiting needs the agent's Redis cache, which is not run. Nginx limits are offered instead.
	for (const key of ["access-control-practices", "practices"]) {
		for (const practice of Array.isArray(doc[key]) ? doc[key] : []) {
			if (practice?.["rate-limit"]?.rules?.length) throw new PolicyError("Rate limit rules are not supported");
		}
	}
	return doc;
}

const logging = (name, enabled) => ({
	name,
	"appsec-logging": { "detect-events": enabled, "prevent-events": enabled, "all-web-requests": false },
	"access-control-logging": { "allow-events": false, "drop-events": enabled },
	// The path alone is useful for tracking down false positives. Query strings, headers and bodies stay out.
	"extended-logging": { "url-path": enabled, "url-query": false, "http-headers": false, "request-body": false },
	"log-destination": enabled ? { cloud: false, stdout: { format: "json" } } : { cloud: false },
});
const webAttacks = (name, mode, confidence) => ({
	name,
	"web-attacks": { "override-mode": mode, "minimum-confidence": confidence },
});
// Names of the conditions in open-appsec exception objects
const exceptionKeys = { url: "url", source_ip: "sourceIp", parameter: "paramName" };

// The base policy, plus a rule per domain of each protected host, plus a loopback-only rule that always prevents so
// that enforcement can be probed whatever the administrator chose.
export function buildPolicy(base, hosts) {
	const doc = parsePolicy(base);
	const add = (key, ...items) => {
		doc[key] = [...(doc[key] ?? []), ...items];
	};
	const rules = [];
	add("custom-responses", { name: "npm-blocked", mode: "response-code-only", "http-response-code": 403 });
	// Events are collected from this trigger. The probe's own are not logged.
	add("log-triggers", logging("npm-events", true), logging("npm-silent", false));
	const practices = new Set();
	for (const host of hosts) {
		const mode = host.mode === "detect" ? "detect-learn" : "prevent-learn";
		const practice = `npm-${mode}-${host.confidence}`;
		if (!practices.has(practice)) add("practices", webAttacks(practice, mode, host.confidence));
		practices.add(practice);
		const exceptions = host.exceptions.map((item, index) => ({
			name: `npm-exception-${host.id}-${index}`,
			action: "accept",
			[exceptionKeys[item.type]]: [item.value],
		}));
		if (exceptions.length) add("exceptions", ...exceptions);
		for (const domain of host.domains)
			rules.push({
				host: domain,
				name: `npm-host-${host.id}`,
				mode,
				practices: [practice],
				triggers: ["npm-events"],
				"custom-response": "npm-blocked",
				exceptions: exceptions.map((item) => item.name),
			});
	}
	rules.push({
		host: canaryHost,
		name: canaryHost,
		mode: "prevent",
		practices: [canaryHost],
		triggers: ["npm-silent"],
		"custom-response": "npm-blocked",
	});
	add("practices", webAttacks(canaryHost, "prevent", "high"));
	// Domains configured here replace rules for the same host in the base policy
	const generated = new Set(rules.map((rule) => rule.host));
	doc.policies["specific-rules"] = [
		...(doc.policies["specific-rules"] ?? []).filter((rule) => !generated.has(rule.host)),
		...rules,
	];
	return dump(doc, { noRefs: true });
}
