// The open-appsec advanced model an administrator uploaded, and how far each replica is with it. The archives are kept
// apart from the configuration snapshot, encrypted in 1 MiB pieces.
export async function up(trx) {
	await trx.raw(`
		CREATE TABLE npm_ha.model (
			id bigserial PRIMARY KEY,
			sha256 text NOT NULL UNIQUE,
			size bigint NOT NULL,
			version text NOT NULL,
			files jsonb NOT NULL,
			chunks integer NOT NULL,
			uploaded_at timestamptz NOT NULL DEFAULT now(),
			uploaded_by integer NOT NULL,
			validated_at timestamptz,
			error text NOT NULL DEFAULT ''
		);
		CREATE TABLE npm_ha.model_chunk (
			model_id bigint NOT NULL REFERENCES npm_ha.model ON DELETE CASCADE,
			seq integer NOT NULL,
			data bytea NOT NULL,
			PRIMARY KEY (model_id, seq)
		);
		-- One row. A null target means the basic model, once "selected" says that a choice was made at all.
		CREATE TABLE npm_ha.model_rollout (
			singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
			generation bigint NOT NULL DEFAULT 0,
			selected boolean NOT NULL DEFAULT false,
			target bigint REFERENCES npm_ha.model,
			previous_selected boolean NOT NULL DEFAULT false,
			previous bigint REFERENCES npm_ha.model,
			state text NOT NULL DEFAULT 'idle' CHECK (state IN ('idle', 'rolling', 'rolled_back')),
			error text NOT NULL DEFAULT '',
			requested_by integer NOT NULL DEFAULT 0,
			-- The replica that is switching models. Only one does at a time.
			holder text,
			lease_until timestamptz
		);
		INSERT INTO npm_ha.model_rollout DEFAULT VALUES;
		CREATE TABLE npm_ha.model_replica (
			name text PRIMARY KEY,
			generation bigint NOT NULL,
			applied text NOT NULL,
			version text NOT NULL,
			state text NOT NULL,
			detail text NOT NULL,
			healthy boolean NOT NULL,
			seen_at timestamptz NOT NULL DEFAULT now()
		);
		UPDATE npm_ha.cluster SET schema_version=5, minimum_reader=5, maximum_reader=5
	`);
}

export async function down() {
	throw new Error("Restore a verified backup to roll back HA state");
}
