import type { HostSecuritySettings } from "src/api/backend";

const lines = (value: string) =>
	value
		.split(/[\s,]+/)
		.map((item) => item.trim())
		.filter(Boolean);

// Form fields hold lists as text and "no policy chosen" as an empty string
export const securityToForm = (settings: HostSecuritySettings) => ({
	...settings,
	waf: { ...settings.waf, policy: settings.waf.policy ?? "" },
	ipAllow: settings.ipAllow.join("\n"),
	ipDeny: settings.ipDeny.join("\n"),
});

export const securityFromForm = (values: ReturnType<typeof securityToForm>): HostSecuritySettings => ({
	...values,
	waf: { ...values.waf, policy: values.waf.policy || null },
	rateLimit: {
		requestsPerSecond: Number(values.rateLimit.requestsPerSecond) || 0,
		burst: Number(values.rateLimit.burst) || 0,
	},
	connectionLimit: Number(values.connectionLimit) || 0,
	maxBodyMb: Number(values.maxBodyMb) || 0,
	ipAllow: lines(values.ipAllow),
	ipDeny: lines(values.ipDeny),
});

export type HostConfiguration = "inherit" | "custom" | "disabled";
type Waf = ReturnType<typeof securityToForm>["waf"];

export const hostConfiguration = (waf: Waf): HostConfiguration => {
	if (!waf.enabled) return "disabled";
	return !waf.policy && waf.mode === "policy" ? "inherit" : "custom";
};

// A custom configuration starts out pinned to the global policy. Exceptions and everything else are kept.
export const withConfiguration = (waf: Waf, configuration: HostConfiguration, globalPolicy: string): Waf => {
	if (configuration === "disabled") return { ...waf, enabled: false };
	if (configuration === "inherit") return { ...waf, enabled: true, policy: "", mode: "policy" };
	const custom = hostConfiguration({ ...waf, enabled: true }) === "custom";
	return { ...waf, enabled: true, policy: custom ? waf.policy : globalPolicy };
};

export const failureLabel = (failOpen: boolean) => (failOpen ? "security.failure.open" : "security.failure.closed");
