import { canaryHost } from "../appsec/policy.js";
import {
	builtinPolicies,
	effectiveHost,
	hostConfiguration,
	hostFingerprint,
	inheritGlobalPolicy,
	SecurityError,
	validateGlobal,
	validateHost,
} from "../appsec/security.js";
import db, { transactionScope } from "../db.js";
import errs from "../lib/error.js";
import { appsecEnabled, haEnabled } from "../lib/ha.js";
import {
	applicationStatistics,
	deployment,
	eventSummary,
	nodeStatus,
	recentEvents,
	trafficData,
} from "../lib/ha-appsec.js";
import { modelStatus, selectModel, storeModel } from "../lib/ha-model.js";
import { currentSecurity, protectionSummary } from "../lib/ha-runtime.js";
import AuditLog from "../models/audit-log.js";
import internalAuditLog from "./audit-log.js";

// Security settings live in the HA configuration snapshot, so these endpoints only exist in HA mode
async function allow(access, permission) {
	await access.can(permission, "security");
	if (!haEnabled) throw new errs.ItemNotFoundError("security");
}

function checked(fn) {
	try {
		return fn();
	} catch (err) {
		if (err instanceof SecurityError) throw new errs.ValidationError(err.message);
		throw err;
	}
}

async function proxyHost(id) {
	const host = await db()("proxy_host").where({ id, is_deleted: 0 }).first("id", "domain_names");
	if (!host) throw new errs.ItemNotFoundError(id);
	return host;
}

const domains = (value) => (typeof value === "string" ? JSON.parse(value) : value);

const global = (security) => ({
	appsec: appsecEnabled,
	defaults: security.defaults,
	builtin: builtinPolicies,
	policies: security.policies,
	base: security.base,
});

const hostView = (security, id) => {
	const { effective, ...settings } = effectiveHost(security, id);
	return { appsec: appsecEnabled, settings, effective };
};

// Model changes commit outside the configuration writer, so their audit entries go with their own transaction
const modelChange = (access) => {
	if (!appsecEnabled) throw new errs.ValidationError("open-appsec is disabled on this installation");
	const user = access.token.getUserId(1);
	const audit = (trx, action, meta) =>
		AuditLog.query(trx).insert({
			user_id: user,
			action,
			object_type: "security-model",
			object_id: 0,
			meta: { name: "Machine learning model", ...meta },
		});
	return { user, audit };
};

const internalSecurity = {
	getModel: async (access) => {
		await allow(access, "settings:get");
		return { appsec: appsecEnabled, ...(await modelStatus(db())) };
	},

	uploadModel: async (access, stream) => {
		await allow(access, "settings:update");
		return storeModel(db(), stream, modelChange(access));
	},

	activateModel: async (access, id) => {
		await allow(access, "settings:update");
		await selectModel(db(), id, modelChange(access));
		return { appsec: appsecEnabled, ...(await modelStatus(db())) };
	},

	get: async (access) => {
		await allow(access, "settings:get");
		return global(currentSecurity());
	},

	update: async (access, data) => {
		await allow(access, "settings:update");
		const scope = transactionScope.getStore();
		const next = checked(() => validateGlobal(data));
		for (const host of Object.values(scope.security.hosts)) {
			const used = host.waf?.policy;
			if (used && !builtinPolicies[used] && !next.policies[used])
				throw new errs.ValidationError("A policy that is in use cannot be removed");
		}
		Object.assign(scope.security, next);
		await internalAuditLog.add(access, {
			action: "updated",
			object_type: "setting",
			meta: { name: "Security defaults and policies" },
		});
		return global(scope.security);
	},

	getHost: async (access, id) => {
		await allow(access, "settings:get");
		await proxyHost(id);
		return hostView(currentSecurity(), id);
	},

	updateHost: async (access, id, data) => {
		await allow(access, "settings:update");
		const host = await proxyHost(id);
		const scope = transactionScope.getStore();
		scope.security.hosts[id] = checked(() => validateHost(data, scope.security));
		const view = hostView(scope.security, id);
		await internalAuditLog.add(access, {
			action: "updated",
			object_type: "proxy-host",
			object_id: id,
			meta: {
				domain_names: domains(host.domain_names),
				security: { waf: view.effective.mode, enabled: view.settings.waf.enabled },
			},
		});
		return view;
	},

	// The hosts are named by the caller, so that exactly the ones shown for confirmation change
	applyGlobal: async (access, ids) => {
		await allow(access, "settings:update");
		if (!appsecEnabled) throw new errs.ValidationError("open-appsec is disabled on this installation");
		const hosts = await db()("proxy_host").whereIn("id", ids).where({ is_deleted: 0 }).select("id", "domain_names");
		if (hosts.length !== ids.length) throw new errs.ValidationError("A selected proxy host no longer exists");
		const { security } = transactionScope.getStore();
		inheritGlobalPolicy(security, ids);
		await internalAuditLog.add(access, {
			action: "updated",
			object_type: "setting",
			meta: {
				name: "Global security policy applied",
				domain_names: hosts.flatMap((host) => domains(host.domain_names)),
			},
		});
		return { updated: ids };
	},

	status: async (access) => {
		await allow(access, "settings:get");
		const security = currentSecurity();
		const nodes = await nodeStatus(db());
		const revision = BigInt((await db()("npm_ha.state").first("revision")).revision);
		const rows = await db()("proxy_host")
			.where({ is_deleted: 0 })
			.orderBy("id")
			.select("id", "domain_names", "enabled");
		return {
			appsec: appsecEnabled,
			protection: protectionSummary(),
			nodes: nodes.map(({ hosts, ...node }) => node),
			events: await eventSummary(db()),
			hosts: rows.map((row) => {
				const { waf, effective } = effectiveHost(security, row.id);
				const names = domains(row.domain_names);
				const wanted = appsecEnabled && waf.enabled && Boolean(row.enabled);
				const fingerprint = wanted ? hostFingerprint(security, row.id, names) : null;
				return {
					id: row.id,
					domain_names: names,
					deployment: deployment(nodes, { id: row.id, revision, fingerprint }),
					enabled: Boolean(row.enabled),
					protected: appsecEnabled && waf.enabled && Boolean(row.enabled),
					mode: effective.mode,
					policy: effective.name,
					fail_open: effective.fail_open,
					fail_open_inherited: waf.fail_open === null,
					exceptions: waf.exceptions.length,
					configuration: hostConfiguration({ waf }),
				};
			}),
		};
	},

	statistics: async (access, window) => {
		await allow(access, "settings:get");
		const security = currentSecurity();
		const rows = await db()("proxy_host")
			.where({ is_deleted: 0 })
			.orderBy("id")
			.select("id", "domain_names", "enabled");
		const hosts = rows.map((row) => {
			const { waf, effective } = effectiveHost(security, row.id);
			return {
				id: row.id,
				domain_names: domains(row.domain_names),
				protected: appsecEnabled && waf.enabled && Boolean(row.enabled),
				mode: effective.mode,
			};
		});
		const data = await trafficData(db(), window);
		return {
			appsec: appsecEnabled,
			window,
			replicas: data.replicas,
			learning_configured: Boolean(process.env.NPM_APPSEC_TUNING_DB),
			learning_run: data.run,
			...applicationStatistics(data, hosts, { canary: canaryHost }),
		};
	},

	events: async (access, filter) => {
		await allow(access, "settings:get");
		return recentEvents(db(), filter);
	},
};

export default internalSecurity;
