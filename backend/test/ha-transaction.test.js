import assert from "node:assert/strict";
import { test } from "node:test";
import { setTimeout as wait } from "node:timers/promises";
import {
	certificateTimeout,
	configureMutation,
	mutationWatchdog,
	serializeTransactionQueries,
	setMutationPhase,
} from "../lib/ha-transaction.js";

test("transaction queries enter the PostgreSQL driver one at a time, including rollback after an error", async () => {
	const order = [];
	let active = 0;
	const trx = {
		client: {
			async _query(connection, command) {
				assert.equal(connection, "same-connection");
				assert.equal(active++, 0);
				order.push(command);
				await wait(5);
				active--;
				if (command === "fail") throw new Error("query failed");
				return command;
			},
		},
	};
	serializeTransactionQueries(trx);
	const query = (command) => trx.client._query("same-connection", command);
	const results = await Promise.allSettled(["owner", "certificate", "fail", "access_list"].map(query));
	assert.deepEqual(
		results.map((result) => result.status),
		["fulfilled", "fulfilled", "rejected", "fulfilled"],
	);
	await query("ROLLBACK");
	assert.deepEqual(order, ["owner", "certificate", "fail", "access_list", "ROLLBACK"]);
});

test("mutation timeout is extended only for Certbot, then restored", async () => {
	const sql = [];
	const phases = [];
	const trx = {
		client: { _query: async () => {} },
		raw: async (...args) => sql.push(args),
	};
	const watchdog = { arm: (...args) => phases.push(args) };
	await configureMutation(trx, watchdog);
	await setMutationPhase(trx, watchdog, true);
	await setMutationPhase(trx, watchdog, false);
	assert.deepEqual(phases, [
		["configuration change", 120000],
		["certificate operation", certificateTimeout + 30000],
		["configuration change", 120000],
	]);
	assert.deepEqual(sql, [
		["SET LOCAL lock_timeout = '8s'"],
		["SET LOCAL statement_timeout = '60s'"],
		["select set_config('idle_in_transaction_session_timeout', ?, true)", ["150000"]],
		["select set_config('idle_in_transaction_session_timeout', ?, true)", [String(certificateTimeout + 60000)]],
		["select set_config('idle_in_transaction_session_timeout', ?, true)", ["150000"]],
	]);
});

test("a watchdog fires for the current phase, and clearing it cancels recovery", async (t) => {
	t.mock.timers.enable({ apis: ["setTimeout"] });
	const timedOut = [];
	const watchdog = mutationWatchdog((phase) => timedOut.push(phase));
	watchdog.arm("first", 100);
	t.mock.timers.tick(50);
	watchdog.arm("second", 100);
	t.mock.timers.tick(50);
	assert.deepEqual(timedOut, []);
	t.mock.timers.tick(50);
	assert.deepEqual(timedOut, ["second"]);
	watchdog.arm("third", 100);
	watchdog.clear();
	t.mock.timers.tick(100);
	assert.deepEqual(timedOut, ["second"]);
});
