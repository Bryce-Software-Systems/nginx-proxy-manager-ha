import { readdirSync, readFileSync } from "node:fs";
import db from "../db.js";
import { bootstrap } from "../setup.js";
import { initializeState } from "./ha-files.js";

const upstream = { directory: "migrations", tableName: "migrations" };
const foundation = { directory: "ha-migrations", schemaName: "npm_ha", tableName: "history" };
const version = 5;
const filenames = ({ directory }) =>
	readdirSync(new URL(`../${directory}/`, import.meta.url))
		.filter((name) => name.endsWith(".js"))
		.sort();
const expected = new Map();

export class SchemaError extends Error {}

// `newer` is a schema of a later release that still admits this one: everything this release knows must be there, and
// what was added since is the later release's business.
async function checkHistory(trx, config, newer) {
	if (!expected.has(config)) expected.set(config, filenames(config));
	const names = await trx(config.tableName)
		.withSchema(config.schemaName ?? "public")
		.orderBy("name")
		.pluck("name");
	const known = expected.get(config);
	const matches = newer ? known.every((name) => names.includes(name)) : names.join(",") === known.join(",");
	if (!matches)
		throw new SchemaError("Incompatible migration history. Check release and run the matching migration job.");
}

export async function verifySchema(trx) {
	const {
		rows: [status],
	} = await trx.raw("select pg_is_in_recovery() or current_setting('transaction_read_only')::boolean as standby");
	if (status.standby) throw new SchemaError("PostgreSQL writer required");
	// A later migration that older instances can live with raises schema_version and maximum_reader and leaves
	// minimum_reader alone. One that raises minimum_reader locks them out.
	const row = await trx("npm_ha.cluster").first();
	if (!row || row.schema_version < version || row.minimum_reader > version || row.maximum_reader < version)
		throw new SchemaError("Incompatible HA schema. Check application version.");
	await checkHistory(trx, upstream, row.schema_version > version);
	await checkHistory(trx, foundation, row.schema_version > version);
	return row.cluster_id;
}

export const checkWriter = () =>
	db().transaction(async (trx) => {
		const identity = await verifySchema(trx);
		const {
			rows: [role],
		} = await trx.raw(`select has_schema_privilege('public','create')
 or has_schema_privilege('npm_ha','create')
 or has_table_privilege('npm_ha.cluster','update') as privileged`);
		if (role.privileged)
			throw new SchemaError("Use a restricted HA runtime role without schema creation or cluster update rights.");
		return identity;
	});

// Grants the runtime role what it needs, then checks that it got that and nothing that would let it change the schema.
// PostgreSQL only warns when the grantor may not grant something, so the result is read back.
export async function grantRuntime(trx, role = process.env.NPM_DB_RUNTIME_USER || "npm_runtime") {
	if (!/^[A-Za-z_][A-Za-z0-9_-]{0,62}$/.test(role)) throw new SchemaError("Unsupported runtime role name");
	const found = await trx.raw("select rolsuper or rolcreaterole as elevated from pg_roles where rolname = ?", [role]);
	if (!found.rows.length) throw new SchemaError(`The runtime role ${role} does not exist. Create it first.`);
	if (found.rows[0].elevated) throw new SchemaError(`The runtime role ${role} must not be an elevated role`);

	const sql = readFileSync(new URL("../ha-grants.sql", import.meta.url), "utf8").replace(/^--.*$/gm, "");
	await trx.raw(sql.replaceAll("npm_runtime", `"${role}"`));

	for (const [, privileges, tables] of sql.matchAll(/^GRANT ([A-Z,]+) ON (?!SCHEMA|ALL)(.+) TO npm_runtime;$/gm))
		for (const table of tables.split(","))
			for (const privilege of privileges.split(",")) {
				const name = table.includes(".") ? table : `public.${table}`;
				const { rows } = await trx.raw("select has_table_privilege(?, ?, ?) as granted", [
					role,
					name,
					privilege,
				]);
				if (!rows[0].granted)
					throw new SchemaError(`Could not grant ${privilege} on ${table}. Check that the migrator owns it.`);
			}
	const {
		rows: [check],
	} = await trx.raw(
		`select has_schema_privilege(?, 'public', 'usage') and has_schema_privilege(?, 'npm_ha', 'usage')
			and has_column_privilege(?, 'npm_ha.state', 'payload', 'update') as usable,
			has_schema_privilege(?, 'public', 'create') or has_schema_privilege(?, 'npm_ha', 'create')
			or has_table_privilege(?, 'npm_ha.cluster', 'update') as privileged`,
		Array(6).fill(role),
	);
	if (!check.usable) throw new SchemaError("Could not grant the runtime role access. Check schema ownership.");
	if (check.privileged) throw new SchemaError(`The runtime role ${role} can change the schema. Restrict it first.`);
}

export async function migrateCluster() {
	return db().transaction(async (trx) => {
		await trx.raw("SET LOCAL lock_timeout = '10s'");
		await trx.raw("SET LOCAL statement_timeout = '60s'");
		// Held through bootstrap and released on commit, rollback or disconnect.
		await trx.raw("SELECT pg_advisory_xact_lock(982401, 1)");
		if (await trx.schema.hasTable("setting")) {
			const applied = await trx("migrations")
				.where({ name: "20211108145214_regenerate_default_host.js" })
				.first();
			if (!applied)
				throw new SchemaError("Upgrade the historical Nginx migration in an isolated standalone copy first.");
		}
		await trx.migrate.latest(upstream);
		await trx.raw("CREATE SCHEMA IF NOT EXISTS npm_ha");
		await trx.migrate.latest(foundation);
		const identity = await verifySchema(trx);
		await initializeState(trx, identity);
		await bootstrap(trx);
		// In the same transaction: a schema the runtime cannot use is never committed
		await grantRuntime(trx);
		return identity;
	});
}
