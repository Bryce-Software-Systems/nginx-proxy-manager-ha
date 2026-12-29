// Each HA write owns one PostgreSQL transaction and, through PgBouncer, one server connection.
// Objection graph fetches and Promise.all must not submit overlapping commands to that connection.
export function serializeTransactionQueries(trx) {
	const client = trx.client;
	const execute = client._query;
	let tail = Promise.resolve();
	// Queue the dialect execution, not client.query: Knex checks transaction completion
	// synchronously when submitting COMMIT and ROLLBACK.
	client._query = function (connection, query) {
		const result = tail.then(() => execute.call(this, connection, query));
		tail = result.catch(() => {});
		return result;
	};
}

export const certificateTimeout = 10 * 60 * 1000;
const mutationTimeout = 120000;
const grace = 30000;

// If the application gets stuck between SQL commands, PostgreSQL must eventually
// release the transaction lock even if the application never reaches rollback.
// The backend watchdog fires first, so a stale route cannot continue changing
// the staged files after another transaction has acquired the lock.
export function mutationWatchdog(onTimeout) {
	let timer;
	const arm = (phase, timeout = mutationTimeout) => {
		clearTimeout(timer);
		timer = setTimeout(() => onTimeout(phase), timeout);
		timer.unref();
	};
	return { arm, clear: () => clearTimeout(timer) };
}

export async function configureMutation(trx, watchdog) {
	serializeTransactionQueries(trx);
	await trx.raw("SET LOCAL lock_timeout = '8s'");
	await trx.raw("SET LOCAL statement_timeout = '60s'");
	await setMutationPhase(trx, watchdog, false);
}

export async function setMutationPhase(trx, watchdog, certificate) {
	const timeout = certificate ? certificateTimeout + grace : mutationTimeout;
	watchdog.arm(certificate ? "certificate operation" : "configuration change", timeout);
	await trx.raw("select set_config('idle_in_transaction_session_timeout', ?, true)", [String(timeout + grace)]);
}
