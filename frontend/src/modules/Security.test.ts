import { describe, expect, it } from "vitest";
import { defaultHostSecurity } from "src/hooks/useSecurity";
import { hostConfiguration, securityFromForm, securityToForm, withConfiguration } from "./Security";

describe("security form values", () => {
	it("survive the round trip and normalise typed input", () => {
		const settings = defaultHostSecurity();
		expect(securityFromForm(securityToForm(settings))).toEqual(settings);
		const form = { ...securityToForm(settings), ipDeny: "10.0.0.1,\n 10.0.0.0/8\n", connectionLimit: "4" as any };
		expect(securityFromForm(form)).toMatchObject({ ipDeny: ["10.0.0.1", "10.0.0.0/8"], connectionLimit: 4 });
	});
});

describe("host configuration", () => {
	const waf = {
		enabled: true,
		policy: "",
		mode: "policy" as const,
		failOpen: true,
		exceptions: [{ type: "url" as const, value: "/upload" }],
	};

	it("moves between inherited, custom and disabled without losing exceptions", () => {
		const custom = withConfiguration(waf, "custom", "recommended");
		expect(hostConfiguration(custom)).toBe("custom");
		const disabled = withConfiguration(custom, "disabled", "recommended");
		expect(hostConfiguration(disabled)).toBe("disabled");
		const inherited = withConfiguration(disabled, "inherit", "recommended");
		expect(inherited).toEqual(waf);
	});
});
