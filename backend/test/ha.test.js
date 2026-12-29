import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { haEnabled, postgresOptions, retryDelay } from "../lib/ha.js";

const valid = {
	DB_POSTGRES_HOST: "database.invalid",
	DB_POSTGRES_USER: "test",
	DB_POSTGRES_PASSWORD: "example",
	DB_POSTGRES_NAME: "npm",
};
test("HA is opt-in", () => assert.equal(haEnabled, false));
test("HA defaults to verified TLS and bounded pool", () => {
	const options = postgresOptions(valid);
	assert.equal(options.ssl.rejectUnauthorized, true);
	assert.deepEqual(options.pool, { min: 0, max: 5, idleTimeoutMillis: 30000 });
});
test("HA permits explicit TLS opt-out only without a CA", () => {
	assert.equal(postgresOptions({ ...valid, DB_POSTGRES_SSL: "false" }).ssl, false);
	assert.throws(
		() => postgresOptions({ ...valid, DB_POSTGRES_SSL: "false", DB_POSTGRES_SSL_CA: "example" }),
		/requires TLS/,
	);
});
for (const key of Object.keys(valid))
	test(`requires ${key}`, () => assert.throws(() => postgresOptions({ ...valid, [key]: "" }), new RegExp(key)));
for (const key of [
	"DB_MYSQL_HOST",
	"DB_SQLITE_FILE",
	"DB_MARIADB_HOST",
	"DB_POSTGRES_SSL",
	"DB_POSTGRES_SSL_CA",
	"DB_POSTGRES_PORT",
	"DB_POSTGRES_POOL_MIN",
])
	test(`rejects invalid or conflicting ${key}`, () =>
		assert.throws(() => postgresOptions({ ...valid, [key]: "invalid" })));
test("secret files preserve whitespace and reject conflicts", (t) => {
	const dir = mkdtempSync(join(tmpdir(), "npm-secret-"));
	t.after(() => rmSync(dir, { recursive: true }));
	const file = join(dir, "password");
	writeFileSync(file, "a % b\n", { mode: 0o600 });
	const env = { ...valid, DB_POSTGRES_PASSWORD__FILE: file };
	assert.throws(() => postgresOptions(env), /conflicting/);
	delete env.DB_POSTGRES_PASSWORD;
	assert.equal(postgresOptions(env).password, "a % b");
});
test("jitter caps retries", () => {
	for (let i = 0; i < 100; i++) {
		const ceiling = Math.min(30000, 1000 * 2 ** i);
		const delay = retryDelay(i);
		assert.ok(delay >= ceiling / 2 && delay < ceiling);
	}
});

test("HA refuses a selected JSON file before any connection or key generation", () => {
	const result = spawnSync(
		process.execPath,
		["--input-type=module", "-e", 'import {configGet} from "./lib/config.js"; configGet("database");'],
		{
			cwd: new URL("../", import.meta.url),
			env: { ...valid, NPM_HA_ENABLED: "true", NODE_ENV: "default" },
			encoding: "utf8",
		},
	);
	assert.equal(result.status, 1);
	assert.match(result.stderr, /environment configuration only/);
});

test("failed migration never echoes a supplied credential", () => {
	const password = "synthetic-secret-marker";
	const result = spawnSync(process.execPath, ["scripts/ha-migrate.js"], {
		cwd: new URL("../", import.meta.url),
		env: {
			...valid,
			NPM_HA_ENABLED: "true",
			NODE_ENV: "production",
			DB_POSTGRES_HOST: "127.0.0.1",
			DB_POSTGRES_PORT: "1",
			DB_POSTGRES_PASSWORD: password,
			DB_POSTGRES_CONNECT_TIMEOUT_MS: "500",
		},
		timeout: 15000,
		encoding: "utf8",
	});
	assert.equal(result.status, 1);
	assert.match(result.stderr, /HA migration failed/);
	assert.ok(!(result.stdout + result.stderr).includes(password));
});
