import { haEnabled } from "../lib/ha.js";

if (!haEnabled) throw new Error("Migration job requires NPM_HA_ENABLED=true");
const { default: db } = await import("../db.js");
const { migrateCluster, SchemaError } = await import("../lib/ha-schema.js");
try {
	await migrateCluster();
	console.info("HA schema and bootstrap verified");
} catch (err) {
	console.error(
		err instanceof SchemaError
			? err.message
			: `HA migration failed (${err.code || err.name}). Check writer, TLS, lock contention, DDL permissions, migration history and initial admin secrets before rerunning.`,
	);
	process.exitCode = 1;
} finally {
	await db().destroy();
}
