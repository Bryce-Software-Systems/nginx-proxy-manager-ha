// open-appsec local policy handling, shared by the management API, the migration job and the agent sidecar.
// Imports only js-yaml so that the agent image can use it without the rest of the backend.
import { dump, load } from "js-yaml";

export const canaryHost = "npm-appsec-canary";
export const policyLimit = 256 * 1024;

export class PolicyError extends Error {}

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

// The two declarative schemas that open-appsec accepts
const schemas = {
	v1: {
		specific: "specific-rules",
		practices: "practices",
		practiceRefs: "practices",
		response: "custom-response",
		responses: "custom-responses",
		triggers: "log-triggers",
	},
	v1beta2: {
		specific: "specificRules",
		practices: "threatPreventionPractices",
		practiceRefs: "threatPreventionPractices",
		response: "customResponses",
		responses: "customResponses",
		triggers: "logTriggers",
	},
};

const schemaOf = (doc) => schemas[doc.apiVersion === "v1beta2" ? "v1beta2" : "v1"];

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
	const schema = schemaOf(doc);
	const names = (key) =>
		new Set(
			list(doc[key], key).map((item) => {
				if (!isObject(item) || typeof item.name !== "string" || !item.name)
					throw new PolicyError(`Every entry in ${key} requires a name`);
				if (item.name.startsWith(canaryHost)) throw new PolicyError(`The name ${canaryHost} is reserved`);
				return item.name;
			}),
		);
	const practices = names(schema.practices);
	const triggers = names(schema.triggers);
	const responses = names(schema.responses);
	const rules = [
		["policies.default", doc.policies.default],
		...list(doc.policies[schema.specific], schema.specific).map((rule, i) => [`${schema.specific}[${i}]`, rule]),
	];
	for (const [where, rule] of rules) {
		if (!isObject(rule)) throw new PolicyError(`${where} must be a mapping`);
		if (rule.mode !== undefined && !modes.includes(rule.mode))
			throw new PolicyError(`${where}.mode is not a known mode`);
		if (where !== "policies.default" && (typeof rule.host !== "string" || !rule.host))
			throw new PolicyError(`${where} requires a host`);
		if (rule.host?.startsWith(canaryHost)) throw new PolicyError(`The host ${canaryHost} is reserved`);
		for (const name of list(rule[schema.practiceRefs], `${where}.${schema.practiceRefs}`))
			if (!practices.has(name)) throw new PolicyError(`${where} refers to an unknown practice`);
		for (const name of list(rule.triggers, `${where}.triggers`))
			if (name && !triggers.has(name)) throw new PolicyError(`${where} refers to an unknown log trigger`);
		const response = rule[schema.response];
		if (response && !responses.has(response)) throw new PolicyError(`${where} refers to an unknown response`);
	}
	// Rate limiting needs the agent's Redis cache, which this deployment does not run.
	for (const key of ["access-control-practices", "accessControlPractices", "practices"]) {
		for (const practice of Array.isArray(doc[key]) ? doc[key] : []) {
			const limit = practice?.["rate-limit"] ?? practice?.rateLimit;
			if (limit?.rules?.length) throw new PolicyError("Rate limit rules are not supported");
		}
	}
	return doc;
}

// Every instance adds a loopback-only rule that always prevents, so that enforcement can be probed
// whatever mode the administrator chose.
export function renderPolicy(text) {
	const doc = parsePolicy(text);
	const schema = schemaOf(doc);
	const v2 = schema === schemas.v1beta2;
	const rule = {
		host: canaryHost,
		mode: "prevent",
		[schema.practiceRefs]: [canaryHost],
		triggers: [canaryHost],
		[schema.response]: canaryHost,
	};
	if (!v2) rule.name = canaryHost;
	if (v2) rule.accessControlPractices = [];
	doc.policies[schema.specific] = [...(doc.policies[schema.specific] ?? []), rule];
	doc[schema.practices] = [
		...(doc[schema.practices] ?? []),
		v2
			? {
					name: canaryHost,
					practiceMode: "prevent",
					webAttacks: { overrideMode: "prevent", minimumConfidence: "high" },
				}
			: { name: canaryHost, "web-attacks": { "override-mode": "prevent", "minimum-confidence": "high" } },
	];
	const response = { name: canaryHost, mode: "response-code-only" };
	response[v2 ? "httpResponseCode" : "http-response-code"] = 403;
	doc[schema.responses] = [...(doc[schema.responses] ?? []), response];
	// Health probes send an attack every few seconds: keep them out of the security log
	const silent = v2
		? {
				name: canaryHost,
				appsecLogging: { detectEvents: false, preventEvents: false, allWebRequests: false },
				accessControlLogging: { allowEvents: false, dropEvents: false },
				logDestination: { cloud: false },
			}
		: {
				name: canaryHost,
				"appsec-logging": { "detect-events": false, "prevent-events": false, "all-web-requests": false },
				"access-control-logging": { "allow-events": false, "drop-events": false },
				"log-destination": { cloud: false },
			};
	doc[schema.triggers] = [...(doc[schema.triggers] ?? []), silent];
	return dump(doc);
}
