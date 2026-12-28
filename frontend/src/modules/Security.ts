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
