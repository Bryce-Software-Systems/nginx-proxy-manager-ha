import { PolicyError } from "../appsec/policy.js";
import db from "../db.js";
import errs from "../lib/error.js";
import { appsecEnabled, haEnabled } from "../lib/ha.js";
import { nodeStatus, readPolicy, writePolicy } from "../lib/ha-appsec.js";
import internalAuditLog from "./audit-log.js";

// The policy lives in the HA schema, so these endpoints only exist in HA mode
function available() {
	if (!haEnabled) throw new errs.ItemNotFoundError("appsec");
}

const internalAppsec = {
	get: async (access) => {
		await access.can("settings:get", "appsec");
		available();
		return { enabled: appsecEnabled, ...(await readPolicy(db())) };
	},

	update: async (access, { policy, revision }) => {
		await access.can("settings:update", "appsec");
		available();
		let next;
		try {
			next = await writePolicy(db(), policy, revision);
		} catch (err) {
			if (err instanceof PolicyError) throw new errs.ValidationError(err.message);
			throw err;
		}
		if (!next) throw new errs.ValidationError("The policy was changed by someone else. Reload it and try again.");
		await internalAuditLog.add(access, {
			action: "updated",
			object_type: "appsec-policy",
			object_id: 1,
			meta: { revision: next },
		});
		return { enabled: appsecEnabled, revision: next, policy };
	},

	status: async (access) => {
		await access.can("settings:list");
		available();
		return { enabled: appsecEnabled, nodes: await nodeStatus(db()) };
	},
};

export default internalAppsec;
