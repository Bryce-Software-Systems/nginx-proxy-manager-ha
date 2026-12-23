#!/usr/bin/env node

import app from "./app.js";
import internalCertificate from "./internal/certificate.js";
import internalIpRanges from "./internal/ip_ranges.js";
import { getPrivateKey } from "./lib/config.js";
import { haEnabled, retryDelay } from "./lib/ha.js";
import { drain, reconcile, startHA } from "./lib/ha-runtime.js";
import { SchemaError } from "./lib/ha-schema.js";
import { global as logger } from "./logger.js";
import { migrateUp } from "./migrate.js";
import { getCompiledSchema } from "./schema/index.js";
import setup, { setupHaLogrotation } from "./setup.js";

let failures = 0;
const IP_RANGES_FETCH_ENABLED = !haEnabled && process.env.IP_RANGES_FETCH_ENABLED !== "false";

async function appStart() {
	return (haEnabled ? startHA().then(() => getPrivateKey()) : migrateUp().then(setup))
		.then(getCompiledSchema)
		.then(() => {
			if (!IP_RANGES_FETCH_ENABLED) {
				logger.info("IP Ranges fetch is disabled by environment variable");
				return;
			}
			logger.info("IP Ranges fetch is enabled");
			return internalIpRanges.fetch().catch((err) => {
				logger.error("IP Ranges fetch failed, continuing anyway:", err.message);
			});
		})
		.then(() => {
			if (haEnabled) {
				setupHaLogrotation();
				reconcile(internalCertificate.processExpiringHosts);
			} else internalCertificate.initTimer();
			if (IP_RANGES_FETCH_ENABLED) {
				internalIpRanges.initTimer();
			}

			const server = app.listen(3000, () => {
				logger.info(`Backend PID ${process.pid} listening on port 3000 ...`);

				process.on("SIGTERM", () => {
					logger.info(`PID ${process.pid} received SIGTERM`);
					server.close(async () => {
						if (haEnabled) await drain();
						logger.info("Stopping.");
						process.exit(0);
					});
				});
			});
		})
		.catch((err) => {
			if (haEnabled) {
				logger.error(
					err instanceof SchemaError
						? err.message
						: `HA startup blocked (${err.code || err.name}). Check database, TLS, secret, file permissions and Nginx configuration.`,
				);
				setTimeout(appStart, retryDelay(failures++));
				return;
			}
			logger.error(`Startup Error: ${err.message}`, err);
			setTimeout(appStart, 1000);
		});
}

try {
	appStart();
} catch (err) {
	logger.fatal(err);
	process.exit(1);
}
