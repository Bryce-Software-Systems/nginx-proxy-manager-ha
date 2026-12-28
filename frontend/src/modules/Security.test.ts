import { describe, expect, it } from "vitest";
import { defaultHostSecurity } from "src/hooks/useSecurity";
import { securityFromForm, securityToForm } from "./Security";

describe("security form values", () => {
	it("survive the round trip and normalise typed input", () => {
		const settings = defaultHostSecurity();
		expect(securityFromForm(securityToForm(settings))).toEqual(settings);
		const form = { ...securityToForm(settings), ipDeny: "10.0.0.1,\n 10.0.0.0/8\n", connectionLimit: "4" as any };
		expect(securityFromForm(form)).toMatchObject({ ipDeny: ["10.0.0.1", "10.0.0.0/8"], connectionLimit: 4 });
	});
});
