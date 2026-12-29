import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { test } from "node:test";
import { promisify } from "node:util";
import { runValidator } from "../lib/ha-validator.js";

// Reproduce the observed nginx syscall: a module writes to fd 0 instead of
// stdout. More than a socket buffer's worth must never block validation.
const writesToStdin = [
	"-e",
	'const fs = require("node:fs"); fs.writeSync(1, "started\\n"); const buf = Buffer.alloc(65536); for(let i=0;i<128;i++) fs.writeSync(0, buf);',
];

test("validator cannot deadlock when a module writes to stdin", { timeout: 10000 }, async () => {
	await assert.rejects(
		promisify(execFile)(process.execPath, writesToStdin, { timeout: 1000, killSignal: "SIGKILL" }),
		(err) => err.killed === true && err.stdout.includes("started"),
	);
	await runValidator(process.execPath, writesToStdin, 5000);
});

test("validator drains output and accepts successful exit only", async () => {
	await runValidator(process.execPath, [
		"-e",
		'process.stdout.write("x".repeat(200000)); process.stderr.write("y".repeat(200000));',
	]);
	await assert.rejects(runValidator(process.execPath, ["-e", "process.exit(1)"]), /validation failed$/);
});

test("validator terminates a stuck child and rejects rather than committing", async () => {
	await assert.rejects(
		runValidator(process.execPath, ["-e", "setInterval(()=>{}, 100)"], 300),
		/validation timed out/,
	);
});
