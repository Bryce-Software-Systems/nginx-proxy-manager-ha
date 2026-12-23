import { AsyncLocalStorage } from "node:async_hooks";
export const transactionScope = new AsyncLocalStorage();
import knex from "knex";
import { configGet, configHas } from "./lib/config.js";
import { haEnabled } from "./lib/ha.js";

let instance = null;

const generateDbConfig = () => {
	if (!configHas("database")) {
		throw new Error(
			"Database config does not exist! Please read the instructions: https://nginxproxymanager.com/setup/",
		);
	}

	const cfg = configGet("database");

	if (cfg.engine === "knex-native") {
		return cfg.knex;
	}

	return {
		client: cfg.engine,
		...(haEnabled
			? {
					pool: cfg.pool,
					acquireConnectionTimeout: cfg.acquireConnectionTimeout,
					log: { warn: () => {}, error: () => {}, debug: () => {}, deprecate: () => {} },
				}
			: {}),
		connection: {
			host: cfg.host,
			user: cfg.user,
			password: cfg.password,
			database: cfg.name,
			port: cfg.port,
			...(haEnabled
				? { ssl: cfg.ssl, connectionTimeoutMillis: cfg.connectionTimeoutMillis }
				: cfg.ssl
					? { ssl: cfg.ssl }
					: {}),
		},
		migrations: {
			tableName: "migrations",
		},
	};
};

const getInstance = () => {
	if (transactionScope.getStore()) return transactionScope.getStore().trx;
	if (!instance) {
		instance = knex(generateDbConfig());
	}
	return instance;
};

export default getInstance;
