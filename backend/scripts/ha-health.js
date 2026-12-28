import { appsecEnabled } from "../lib/ha.js";
import { createHealthServer, createProbes, readStatus } from "../lib/ha-health.js";
import { statusFile } from "../lib/ha-status.js";

const port = Number(process.env.NPM_HEALTH_PORT || 8089);
createHealthServer(createProbes({ appsec: appsecEnabled, status: readStatus(statusFile) })).listen(
	port,
	"0.0.0.0",
	() => console.info(`Health server listening on port ${port}`),
);
