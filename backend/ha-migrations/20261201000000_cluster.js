export async function up(knex) {
	await knex.raw(`CREATE TABLE npm_ha.cluster (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 cluster_id uuid NOT NULL DEFAULT gen_random_uuid(),
 recovery_epoch bigint NOT NULL DEFAULT 1 CHECK(recovery_epoch > 0),
 schema_version integer NOT NULL DEFAULT 1,
 minimum_reader integer NOT NULL DEFAULT 1,
 maximum_reader integer NOT NULL DEFAULT 1,
 initialized_at timestamptz NOT NULL DEFAULT now(),
 initialized_by text NOT NULL DEFAULT current_user
 )`);
	await knex.raw("INSERT INTO npm_ha.cluster DEFAULT VALUES");
}

export async function down() {
	throw new Error("Automatic HA schema downgrade is unsupported");
}
