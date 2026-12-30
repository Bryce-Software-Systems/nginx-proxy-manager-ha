import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { containerMemory, createController, createEngine } from "../appsec/model-agent.js";
import { ArchiveError, createJsonChecker, readArchive } from "../appsec/model-archive.js";
import { IntegrityError } from "../appsec/model-rollout.js";

function entry(name, content = "", { type = "0", link = "" } = {}) {
	const data = Buffer.from(content);
	const header = Buffer.alloc(512);
	header.write(name, 0);
	header.write("0000644\0", 100);
	header.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124);
	header.write("        ", 148);
	header.write(type, 156);
	header.write(link, 157);
	header.write("ustar\0", 257);
	const sum = header.reduce((total, byte) => total + byte, 0);
	header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148);
	return Buffer.concat([header, data, Buffer.alloc((512 - (data.length % 512)) % 512)]);
}

const tar = (...entries) => Buffer.concat([...entries, Buffer.alloc(1024)]);
const archive = (...entries) => gzipSync(tar(...entries));
const model = JSON.stringify({ model_version: "Test model, V9", waap_signatures: { words_regex_list: ["a\n\u00e9"] } });
const read = (data, options) => readArchive(Readable.from([data]), options);

function directory(t) {
	const dir = mkdtempSync(join(tmpdir(), "npm-model-"));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	return dir;
}

test("a vendor-shaped archive is accepted and only data files are written", async (t) => {
	const dir = directory(t);
	const data = archive(entry("./", "", { type: "5" }), entry("./waap.data", model), entry("LICENSE.txt", "terms"));
	const result = await read(data, { directory: dir });
	assert.equal(result.version, "Test model, V9");
	assert.equal(result.sha256, createHash("sha256").update(data).digest("hex"));
	assert.deepEqual(readdirSync(dir), ["waap.data"]);
	assert.equal(result.files[0].sha256, createHash("sha256").update(model).digest("hex"));
});

test("an archive delivered one byte at a time reads the same", async () => {
	const data = archive(entry("waap.data", model));
	const result = await readArchive(Readable.from([...data].map((byte) => Buffer.from([byte]))));
	assert.equal(result.version, "Test model, V9");
});

const good = entry("waap.data", model);
const rejected = {
	"a parent path": [archive(good, entry("../../etc/passwd", "x")), /Unsafe path/],
	"an absolute path": [archive(good, entry("/etc/passwd", "x")), /Unsafe path/],
	"a nested path": [archive(good, entry("sub/waap.data", model)), /Unsafe path/],
	"a symlink": [archive(entry("waap.data", "", { type: "2", link: "/etc/shadow" })), /regular files/],
	"a hard link": [archive(good, entry("1.data", "", { type: "1", link: "waap.data" })), /regular files/],
	"a device": [archive(good, entry("1.data", "", { type: "3" })), /regular files/],
	"a directory": [archive(good, entry("scripts/", "", { type: "5" })), /directories/],
	"a script": [archive(good, entry("install.sh", "#!/bin/sh")), /Unexpected file/],
	"a duplicate": [archive(good, good), /twice/],
	"a pax rename": [archive(entry("pax", "20 path=../../escape\n", { type: "x" }), good), /tar extension/],
	"a GNU long name": [archive(entry("././@LongLink", "x", { type: "L" }), good), /regular files|Unsafe/],
	"no model": [archive(entry("LICENSE", "terms")), /does not contain waap.data/],
	"invalid JSON": [archive(entry("waap.data", "{not json")), /not valid JSON/],
	"a truncated model": [archive(entry("waap.data", model.slice(0, -1))), /not valid JSON/],
	"no version": [archive(entry("waap.data", '{"waap_signatures":{}}')), /model_version/],
	"no signatures": [archive(entry("waap.data", '{"model_version":"x"}')), /waap_signatures/],
	"bad data in another file": [archive(good, entry("1.data", "junk")), /not valid JSON/],
	"a truncated archive": [gzipSync(tar(good).subarray(0, 700)), /truncated/],
	"data after the end": [gzipSync(Buffer.concat([tar(good), Buffer.from("x")])), /after the end/],
	"a damaged header": [gzipSync(Buffer.alloc(1024, 7)), /Damaged|truncated/],
	"a cut gzip stream": [archive(good).subarray(0, 40), /gzip/],
	"not gzip": [Buffer.from("PK\u0003\u0004 not a tarball"), /gzip/],
	"an empty file": [Buffer.alloc(0), /gzip|truncated/],
};

for (const [name, [data, message]] of Object.entries(rejected))
	test(`rejects ${name}`, async (t) => {
		const dir = directory(t);
		await assert.rejects(
			() => read(data, { directory: dir }),
			(err) => err instanceof ArchiveError && message.test(err.message),
		);
	});

test("size limits stop an upload and a decompression bomb", async () => {
	const bomb = archive(entry("waap.data", " ".repeat(4 * 1024 * 1024)));
	assert.ok(bomb.length < 16384);
	await assert.rejects(() => read(bomb, { unpacked: 1024 * 1024 }), /unpacks to more than 1 MB/);
	await assert.rejects(() => read(archive(good), { limit: 10 }), /larger than/);
});

test("the JSON check agrees with JSON.parse", () => {
	const check = (text) => {
		const checker = createJsonChecker();
		checker.write(Buffer.from(text));
		checker.end();
	};
	const samples = [
		'{"a":[1,-2.5e+3,0,true,false,null,"\\u00e9\\n",{}],"b":{"c":[]}}',
		"[]",
		' "x" ',
		"12",
		"{,}",
		"[1,]",
		'{"a":}',
		'{"a" 1}',
		"{a:1}",
		"[1 2]",
		"01",
		"1.",
		"tru",
		'"\\x"',
		'"a',
		"{}{}",
		"[[[]]",
		"]",
		"",
		"+1",
		"NaN",
		'"\t"',
	];
	for (const sample of samples) {
		let valid = true;
		try {
			JSON.parse(sample);
		} catch {
			valid = false;
		}
		if (valid) check(sample);
		else assert.throws(() => check(sample), ArchiveError, sample);
	}
});

// ---- the replica's side of a change

const sha = "a".repeat(64);
const uploaded = { key: sha, sha256: sha, version: "Test model, V9", files: [], chunks: 1 };

function setup({
	fails = [],
	acquire = true,
	healthy = true,
	prepare,
	state = "rolling",
	target = uploaded,
	quiet = 0,
	small = false,
} = {}) {
	const calls = [];
	let rollbackFails = 0;
	let releaseFails = 0;
	const rollout = {
		read: async () => ({ generation: "4", state, requestedBy: 1, target, previous: { key: "basic" } }),
		archive: () => null,
		report: async (value) => calls.push(`report ${value.state} ${value.applied}`),
		acquire: async () => acquire,
		release: async () => {
			if (releaseFails-- > 0) throw new Error("database down");
			calls.push("release");
		},
		complete: async (_, key) => calls.push(`complete ${key}`),
		rollback: async (_, reason) => {
			if (rollbackFails-- > 0) throw new Error("database down");
			calls.push(`rollback ${reason}`);
			return true;
		},
		forget: async () => {},
	};
	const engine = {
		prepare: async (value) => {
			if (prepare) await prepare(value);
			calls.push(`prepare ${value.key}`);
		},
		activate: async (key) => {
			calls.push(`activate ${key}`);
			if (fails.includes(key)) throw new Error("The inspection test failed");
		},
		room: () => {
			if (small) throw new ArchiveError("Not enough memory for this model");
		},
		intact: async () => true,
		boot: () => {},
		wasRead: () => true,
		version: () => "",
		clean: () => {},
	};
	const controller = createController({
		rollout,
		engine,
		probe: async () => healthy,
		policyLoaded: () => true,
		quiet,
	});
	return {
		calls,
		controller,
		failRelease: (times) => {
			releaseFails = times;
		},
		loseDatabase: (times) => {
			rollbackFails = times;
		},
	};
}

test("a change is prepared, then switched under the lease and released", async () => {
	const { calls, controller } = setup();
	await controller.tick();
	assert.deepEqual(
		calls.filter((call) => !call.startsWith("report")),
		[`prepare ${sha}`, `prepare ${sha}`, `activate ${sha}`, "release"],
	);
	assert.equal(controller.current().key, sha);
	await controller.tick();
	assert.ok(calls.includes(`complete ${sha}`));
});

test("a turn that could not be given back is released once the database answers", async () => {
	const { calls, controller, failRelease } = setup();
	failRelease(2);
	await controller.tick();
	await assert.rejects(() => controller.tick(), /database down/);
	assert.ok(!calls.includes("release"));
	await controller.tick();
	await controller.tick();
	assert.equal(calls.filter((call) => call === "release").length, 1);
});

test("without its turn a replica does not touch the engine", async () => {
	const { calls, controller } = setup({ acquire: false });
	await controller.tick();
	assert.ok(!calls.some((call) => call.startsWith("activate")));
	assert.ok(calls.includes("report waiting native"));
});

test("a model that does not load is replaced by the previous one and rolled back once", async () => {
	const { calls, controller } = setup({ fails: [sha] });
	await controller.tick();
	await controller.tick();
	assert.deepEqual(
		calls.filter((call) => call.startsWith("activate")),
		[`activate ${sha}`, "activate native"],
	);
	assert.match(
		calls.find((call) => call.startsWith("rollback")),
		/inspection test failed.*previous model/,
	);
	assert.equal(controller.current().key, "native");
});

test("a rollback that cannot be recorded is retried, and the model is not tried again meanwhile", async () => {
	const { calls, controller, loseDatabase } = setup({ fails: [sha] });
	loseDatabase(1);
	await assert.rejects(() => controller.tick(), /database down/);
	assert.equal(controller.current().key, "native");
	await controller.tick();
	assert.equal(calls.filter((call) => call === `activate ${sha}`).length, 1);
	assert.equal(calls.filter((call) => call.startsWith("rollback")).length, 1);
});

test("a damaged stored model is rolled back without touching the engine", async () => {
	const { calls, controller } = setup({
		prepare: () => {
			throw new IntegrityError("The stored model failed its integrity check");
		},
	});
	await controller.tick();
	assert.ok(!calls.some((call) => call.startsWith("activate")));
	assert.match(
		calls.find((call) => call.startsWith("rollback")),
		/integrity/,
	);
});

test("a database outage while downloading keeps the model in force and fails nothing", async () => {
	const { calls, controller } = setup({
		prepare: () => {
			throw Object.assign(new Error("gone"), { code: "ECONNREFUSED" });
		},
	});
	await assert.rejects(() => controller.tick(), /gone/);
	assert.deepEqual(calls, []);
	assert.equal(controller.current().key, "native");
});

test("a change is not declared complete right after start or an outage", async () => {
	const { calls, controller } = setup({ quiet: 60000 });
	await controller.tick();
	await controller.tick();
	assert.ok(calls.includes(`report active ${sha}`));
	assert.ok(!calls.some((call) => call.startsWith("complete")));
});

test("a model there is no room for is refused without touching the engine", async () => {
	const { calls, controller } = setup({ small: true });
	await controller.tick();
	assert.ok(!calls.some((call) => call.startsWith("activate")));
	assert.match(
		calls.find((call) => call.startsWith("rollback")),
		/Not enough memory/,
	);
});

test("the container memory limit is read, and no limit means none", (t) => {
	const root = directory(t);
	assert.equal(containerMemory(root), null);
	writeFileSync(join(root, "memory.max"), "max\n");
	assert.equal(containerMemory(root), null);
	writeFileSync(join(root, "memory.max"), `${1024 ** 3}\n`);
	writeFileSync(join(root, "memory.current"), "1000000\n");
	writeFileSync(join(root, "memory.stat"), "anon 1\ninactive_file 400000\n");
	assert.deepEqual(containerMemory(root), { limit: 1024 ** 3, used: 600000 });
});

// The engine against files laid out as in the container, with process replacement simulated
test("the engine switches by path, proves the file was read and keeps the previous model", async (t) => {
	const root = directory(t);
	const paths = {
		models: join(root, "models"),
		vendor: join(root, "vendor"),
		proc: join(root, "proc"),
		cgroup: root,
	};
	paths.config = join(root, "handler.json");
	for (const dir of [paths.vendor, join(paths.models, "basic"), paths.proc]) mkdirSync(dir, { recursive: true });
	writeFileSync(join(paths.models, "basic", "waap.data"), model);
	writeFileSync(paths.config, '{"HTTP manager":{}}');
	const process_ = (pid) => {
		mkdirSync(join(paths.proc, String(pid)));
		writeFileSync(join(paths.proc, String(pid), "cmdline"), "/x/cp-nano-http-transaction-handler\0--id=1\0");
	};
	process_(10);
	let read = true;
	const engine = createEngine({
		paths,
		probe: async () => true,
		pause: async () => {
			if (read) readFileSync(join(paths.models, "basic", "waap.data"));
		},
		kill: (pid) => {
			rmSync(join(paths.proc, String(pid)), { recursive: true });
			process_(pid + 1);
		},
		timeout: 2000,
	});
	await engine.activate("basic");
	const config = JSON.parse(readFileSync(paths.config, "utf8"));
	assert.equal(config.WAAP["Sigs file path"][0].value, join(paths.models, "basic", "waap.data"));
	assert.ok("HTTP manager" in config);
	assert.equal(await engine.intact({ key: "basic" }), true);
	read = false;
	await assert.rejects(() => engine.activate("basic"), /did not read the model/);
});
