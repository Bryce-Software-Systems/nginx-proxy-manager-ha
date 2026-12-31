// Traffic statistics and the latest result of open-appsec's learning computation. Only additions: instances of the
// previous release keep running beside this schema, so minimum_reader stays.
export async function up(trx) {
	await trx.raw(`
		-- Counters per hour, replica and application, from the agent's own telemetry and inspection failures
		CREATE TABLE npm_ha.traffic (
			bucket timestamptz NOT NULL,
			node text NOT NULL,
			asset text NOT NULL,
			metric text NOT NULL,
			value bigint NOT NULL,
			PRIMARY KEY (bucket, node, asset, metric)
		);
		-- What the open-appsec tuning service last reported for each application
		CREATE TABLE npm_ha.learning (
			asset text PRIMARY KEY,
			statistics jsonb NOT NULL,
			suggestions jsonb NOT NULL,
			computed_at timestamptz NOT NULL
		);
		-- One row: which replica computes next, and how the last attempt went
		CREATE TABLE npm_ha.learning_run (
			singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
			claimed_at timestamptz NOT NULL DEFAULT '-infinity',
			completed_at timestamptz,
			tenant text NOT NULL DEFAULT '',
			error text NOT NULL DEFAULT ''
		);
		INSERT INTO npm_ha.learning_run DEFAULT VALUES;
		ALTER TABLE npm_ha.security_event ADD COLUMN confidence text NOT NULL DEFAULT '';
		UPDATE npm_ha.cluster SET schema_version=6, maximum_reader=6
	`);
}

export async function down() {
	throw new Error("Restore a verified backup to roll back HA state");
}
