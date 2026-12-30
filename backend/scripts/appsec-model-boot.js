// Applies the model the sidecar staged, before the inspection service starts for the first time. With no model chosen
// in the interface, the engine stays as the vendor installer set it up.
import { copyFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createEngine, enginePaths } from "../appsec/model-agent.js";
import { modelData } from "../appsec/model-archive.js";

// What the installer put in place, including a mounted /advanced-model archive, to be able to return to it
const native = join(enginePaths.models, "native");
mkdirSync(native, { recursive: true, mode: 0o700 });
copyFileSync(join(enginePaths.vendor, modelData), join(native, modelData));

const choice = join(enginePaths.models, "boot");
if (existsSync(choice)) {
	const engine = createEngine({ probe: async () => false });
	const key = readFileSync(choice, "utf8");
	engine.select(key);
	// From here on only the inspection processes read it, which is how the sidecar knows that they did
	engine.unread(key);
}
