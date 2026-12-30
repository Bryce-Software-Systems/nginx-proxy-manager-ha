// Puts the selected ML model in force on this replica. Each model has its own directory in memory-backed storage, so
// the model in force stays untouched while the next one is prepared and can be returned to at once. Only the
// inspection processes restart. Nginx does not, and refuses requests while it cannot have them inspected.
import { createHash, randomUUID } from "node:crypto";
import {
	chmodSync,
	closeSync,
	copyFileSync,
	createReadStream,
	existsSync,
	mkdirSync,
	openSync,
	readdirSync,
	readFileSync,
	readSync,
	renameSync,
	rmSync,
	statSync,
	utimesSync,
	writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { ArchiveError, dataFiles, modelData, readArchive } from "./model-archive.js";
import { IntegrityError } from "./model-rollout.js";

export const enginePaths = {
	// Cleared by the start script at every start of the agent
	models: "/etc/cp/npm-model",
	// Where the vendor installer puts the model and where its tools report the version from
	vendor: "/etc/cp/conf/waap",
	config: "/etc/cp/conf/cp-nano-http-transaction-handler-conf.json",
	basic: `/opt/openappsec/basic-model/${modelData}`,
	proc: "/proc",
	cgroup: "/sys/fs/cgroup",
};

// Each inspection process parses the whole model. Measured with a 42 MB file: about six times its size per process.
const bytesPerByte = 7;

// The container's memory limit and what of it is in use, or null without a limit
export function containerMemory(root) {
	const number = (file) => Number(readFileSync(join(root, file), "utf8").trim());
	const stat = (file, name) =>
		Number(new RegExp(`^${name} (\\d+)`, "m").exec(readFileSync(join(root, file), "utf8"))?.[1] ?? 0);
	for (const [limit, used, stats, cache] of [
		["memory.max", "memory.current", "memory.stat", "inactive_file"],
		["memory/memory.limit_in_bytes", "memory/memory.usage_in_bytes", "memory/memory.stat", "total_inactive_file"],
	]) {
		try {
			const value = number(limit);
			// "max", or the very large number that stands for it
			if (!(value < 2 ** 50)) return null;
			return { limit: value, used: number(used) - stat(stats, cache) };
		} catch {
			// The other cgroup version
		}
	}
	return null;
}

const checksum = async (file) => {
	const hash = createHash("sha256");
	for await (const chunk of createReadStream(file)) hash.update(chunk);
	return hash.digest("hex");
};

export function modelVersion(file) {
	try {
		const head = Buffer.alloc(4096);
		const fd = openSync(file, "r");
		const length = readSync(fd, head, 0, head.length, 0);
		closeSync(fd);
		return /"model_version"\s*:\s*"([^"\\]{0,120})"/.exec(head.toString("utf8", 0, length))?.[1] ?? "";
	} catch {
		return "";
	}
}

export function createEngine({
	paths = enginePaths,
	probe,
	timeout = 90000,
	// How long restarted processes may take to pass the test. Requests are refused meanwhile.
	settle = 30000,
	pause = delay,
	kill = process.kill,
}) {
	const directory = (key) => join(paths.models, key);
	const signatures = (key) => join(directory(key), modelData);

	function handlers() {
		return readdirSync(paths.proc)
			.filter((entry) => /^\d+$/.test(entry))
			.filter((entry) => {
				try {
					return readFileSync(join(paths.proc, entry, "cmdline"), "utf8")
						.split("\0")[0]
						.endsWith("/cp-nano-http-transaction-handler");
				} catch {
					return false;
				}
			})
			.map(Number)
			.sort((a, b) => a - b);
	}

	async function intactFiles(dir, files) {
		for (const file of files)
			if (!existsSync(join(dir, file.name)) || (await checksum(join(dir, file.name))) !== file.sha256)
				return false;
		return true;
	}

	// Makes the model's files available, verified against the manifest. Nothing changes for the running engine.
	async function prepare(model, archive) {
		const dir = directory(model.key);
		if (model.key === "native") {
			if (!existsSync(signatures("native"))) throw new Error("The built-in model is not available");
			return;
		}
		if (model.key === "basic") {
			mkdirSync(dir, { recursive: true, mode: 0o700 });
			copyFileSync(paths.basic, signatures("basic"));
			chmodSync(signatures("basic"), 0o600);
			return;
		}
		if (!/^[a-f0-9]{64}$/.test(model.key)) throw new IntegrityError("Unexpected model checksum");
		if (await intactFiles(dir, model.files)) return;
		rmSync(dir, { recursive: true, force: true });
		const staging = join(paths.models, `.staging-${randomUUID()}`);
		mkdirSync(staging, { recursive: true, mode: 0o700 });
		try {
			const result = await readArchive(archive(model), { directory: staging });
			const names = (files) => files.map((file) => `${file.name}:${file.sha256}`).sort();
			if (result.sha256 !== model.sha256 || names(result.files).join() !== names(model.files).join())
				throw new IntegrityError("The model does not match the checksum recorded at upload");
			renameSync(staging, dir);
		} finally {
			rmSync(staging, { recursive: true, force: true });
		}
	}

	// Files of an archive that were put next to the engine's own, so that they can be taken away again
	const added = new Set();

	// Points the engine at the model. The copy next to the engine's own data is what `open-appsec-ctl -s` reports.
	function select(key) {
		const config = JSON.parse(readFileSync(paths.config, "utf8"));
		config.WAAP = { ...config.WAAP, "Sigs file path": [{ value: signatures(key) }] };
		writeFileSync(`${paths.config}.new`, JSON.stringify(config, null, 4), { mode: 0o600 });
		renameSync(`${paths.config}.new`, paths.config);
		for (const name of dataFiles) {
			const source = join(directory(key), name);
			const target = join(paths.vendor, name);
			if (existsSync(source)) {
				copyFileSync(source, `${target}.new`);
				renameSync(`${target}.new`, target);
				if (name !== modelData) added.add(name);
			} else if (added.delete(name)) rmSync(target, { force: true });
		}
	}

	// Only the inspection processes know this file's path, so a later read of it is theirs
	const unread = (key) => utimesSync(signatures(key), 0, statSync(signatures(key)).mtime);
	const wasRead = (key) => statSync(signatures(key)).atimeMs > 86400000;

	// A new set of processes has read the model, stays up, blocks the test attack and passes the harmless request
	async function verify(key, before) {
		const deadline = Date.now() + timeout;
		let stable = 0;
		let running = "";
		let problem = "The inspection processes did not restart";
		let replacedAt = 0;
		while (Date.now() < deadline && !(replacedAt && !stable && Date.now() - replacedAt > settle)) {
			await pause(1000);
			const now = handlers();
			const replaced = now.length >= Math.max(1, before.length) && !now.some((pid) => before.includes(pid));
			if (!replaced) {
				stable = 0;
				continue;
			}
			replacedAt ||= Date.now();
			if (!wasRead(key)) problem = "The engine did not read the model";
			else if (!(await probe())) problem = "The inspection test failed";
			else if (now.join() !== running) problem = "The inspection processes keep restarting";
			else if (++stable >= 5) return;
			if (now.join() !== running) stable = 0;
			running = now.join();
		}
		throw new Error(problem);
	}

	// Refuses a model this container has no room for, before anything is touched. The inspection processes are
	// replaced, so what they hold for the model in force becomes free.
	function room(key, running) {
		const memory = containerMemory(paths.cgroup);
		if (!memory) return;
		const processes = Math.max(1, handlers().length);
		const need = processes * bytesPerByte * statSync(signatures(key)).size;
		let freed = 0;
		try {
			freed = processes * (bytesPerByte - 2) * statSync(signatures(running)).size;
		} catch {
			// The model in force has no file of its own yet
		}
		const free = memory.limit - memory.used + freed;
		if (need > free) {
			const mb = (bytes) => Math.ceil(bytes / 1048576);
			throw new ArchiveError(
				`Not enough memory for this model: ${processes} inspection processes need about ${mb(need)} MB, ${mb(Math.max(0, free))} MB is free`,
			);
		}
	}

	async function activate(key) {
		const before = handlers();
		select(key);
		// Last, because select() reads the file itself
		unread(key);
		for (const pid of before) {
			try {
				kill(pid, "SIGTERM");
			} catch {
				// Already gone
			}
		}
		await verify(key, before);
	}

	// Whether the engine is still set up for the model. An agent update must not quietly bring another one back.
	async function intact(model) {
		if (model.key === "native") return true;
		try {
			const config = JSON.parse(readFileSync(paths.config, "utf8"));
			if (config.WAAP?.["Sigs file path"]?.[0]?.value !== signatures(model.key)) return false;
			return model.files
				? await intactFiles(directory(model.key), model.files)
				: existsSync(signatures(model.key));
		} catch {
			return false;
		}
	}

	// For the start script, which applies the choice before the inspection service first starts
	function boot(key) {
		writeFileSync(join(paths.models, "boot"), key, { mode: 0o600 });
	}

	// From the copy next to the engine's own data: reading the model's own file would undo the proof of loading
	const version = () => modelVersion(join(paths.vendor, modelData));

	// Drops models that are no longer the one in force or the one before it
	function clean(keep) {
		if (!existsSync(paths.models)) return;
		for (const name of readdirSync(paths.models))
			if (/^[a-f0-9]{64}$|^\.staging-/.test(name) && !keep.includes(name))
				rmSync(join(paths.models, name), { recursive: true, force: true });
	}

	return { prepare, room, activate, select, unread, intact, boot, wasRead, version, clean, handlers };
}

const retryAfter = 300000;
const startupGrace = 180000;

// `rollout` is the database side, `engine` the local one. `policyLoaded` says whether the agent is able to inspect at
// all, and `publish` makes the state known to this container before and after a switch.
export function createController({
	rollout,
	engine,
	probe,
	policyLoaded,
	publish = () => {},
	exclusive = (fn) => fn(),
	log = () => {},
	quiet = 40000,
}) {
	// What the engine is running. `checked` turns false while that still has to be confirmed.
	let current = { key: "native", checked: true };
	let generation = "0";
	let switching = false;
	let state = "starting";
	let detail = "";
	let failed = { id: "", at: 0 };
	// A failure the cluster has to hear about, kept until the database accepts it
	let unreported = null;
	// Whether this replica still has the turn to switch
	let holding = false;
	let prepared = "";
	let checkAt = 0;
	// Since when the database has answered without interruption
	let connectedSince = Date.now();

	const report = async (healthy) =>
		rollout.report({
			generation,
			applied: current.key,
			version: engine.version(),
			state,
			detail: detail.slice(0, 500),
			healthy,
		});

	// Before the agent starts: stages the last model that worked, so that a new container never begins on another one
	async function boot() {
		const next = await rollout.read();
		generation = next.generation;
		const model = next.state === "rolling" ? next.previous : next.target;
		if (model.key === "native") return;
		await engine.prepare(model, rollout.archive);
		engine.boot(model.key);
		current = { ...model, checked: false, startedAt: Date.now() };
	}

	async function fail(reason) {
		state = "failed";
		detail = reason;
		log(`Model change failed: ${reason}`);
		unreported = { generation, reason };
		await flush();
	}

	async function flush() {
		if (!unreported) return;
		if (await rollout.rollback(unreported.generation, unreported.reason))
			log("The cluster returns to the previous model");
		unreported = null;
	}

	async function letGo() {
		await rollout.release();
		holding = false;
	}

	async function change(next, target) {
		const id = `${next.generation}:${target.key}`;
		if (failed.id === id && Date.now() - failed.at < retryAfter) return;
		state = "preparing";
		try {
			// Once while waiting for a turn. The files are verified again right before they are used.
			if (prepared !== id) await engine.prepare(target, rollout.archive);
			prepared = id;
			engine.room(target.key, current.key);
		} catch (err) {
			// Trouble reaching the database is retried. A damaged or unacceptable model is not.
			if (!(err instanceof IntegrityError || err instanceof ArchiveError)) throw err;
			failed = { id, at: Date.now() };
			return fail(err.message);
		}
		if (!policyLoaded()) {
			state = "waiting";
			detail = "Waiting for the security policy to load";
			return;
		}
		const healthy = await probe();
		if (!(await rollout.acquire(next.generation, healthy))) {
			state = "waiting";
			detail = healthy ? "Waiting for the other replicas" : "Waiting until inspection works here";
			return;
		}
		holding = true;
		try {
			await exclusive(() => swap(next, target, id));
		} finally {
			// Tried again each round while the database is away, so that the others do not wait for the lease to expire
			await letGo().catch(() => {});
		}
	}

	async function swap(next, target, id) {
		const previous = current;
		switching = true;
		state = "activating";
		detail = "";
		publish();
		try {
			await engine.prepare(target, rollout.archive).catch((err) => {
				// The next round checks again and records what is wrong
				prepared = "";
				throw err;
			});
			await report(false).catch(() => {});
			log(`Switching to the ${target.key === "basic" ? "basic" : "selected"} model`);
			try {
				await engine.activate(target.key);
				current = { ...target, checked: true };
				state = "active";
				log("The new model is loaded and inspection works");
			} catch (err) {
				failed = { id, at: Date.now() };
				let restored = "the previous model is in force again";
				try {
					await engine.activate(previous.key);
					current = { ...previous, checked: true };
				} catch (again) {
					current = { ...previous, checked: false };
					restored = `returning to the previous model also failed (${again.message})`;
				}
				generation = next.generation;
				await fail(`${err.message}; ${restored}`);
			}
		} finally {
			switching = false;
			publish();
		}
	}

	async function tick() {
		try {
			await step();
		} catch (err) {
			connectedSince = Date.now();
			throw err;
		}
	}

	async function step() {
		await flush();
		if (holding) await letGo();
		const next = await rollout.read();
		generation = next.generation;
		const target = next.target;

		// Confirm what was set up at start, and now and then that it is still what runs
		if (!current.checked && policyLoaded() && (await probe()) && engine.wasRead(current.key))
			current.checked = true;
		if (current.checked && Date.now() > checkAt) {
			checkAt = Date.now() + 60000;
			if (!(await engine.intact(current))) {
				log("The engine is no longer set up for the selected model");
				current.checked = false;
			}
		}

		// A starting agent needs a moment. Restarting the engine then would only delay it.
		const starting = !current.checked && current.startedAt && Date.now() - current.startedAt < startupGrace;

		if (target.key === current.key && starting) {
			state = "starting";
			await report(await probe());
		} else if (target.key === current.key && current.checked) {
			state = "active";
			detail = next.state === "rolled_back" ? detail : "";
			await report(await probe());
			// After an outage the other replicas' reports are old. Calling the change complete then would leave them
			// without the rollback that protects it.
			if (next.state === "rolling" && Date.now() - connectedSince >= quiet)
				await rollout.complete(next.generation, current.key);
		} else {
			await change(next, target);
			await report(await probe());
		}
		engine.clean([current.key, target.key, next.previous.key]);
		await rollout.forget();
	}

	return { boot, tick, isSwitching: () => switching, current: () => current };
}
