// Strict reader for the open-appsec advanced model archive (open-appsec-advanced-model.tgz). The vendor installs it with
// `tar -xzf ... -C /etc/cp/conf/waap`, so its files sit at the root. Nothing here runs or trusts anything in it: only
// the data files the engine reads are written out, under names taken from a fixed list.
import { createHash } from "node:crypto";
import { closeSync, openSync, writeSync } from "node:fs";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import { createGunzip } from "node:zlib";

// The vendor publishes no sizes. The bundled basic model is 1.7 MB.
export const archiveLimit = 32 * 1024 * 1024;
export const unpackedLimit = 128 * 1024 * 1024;

export const modelData = "waap.data";
// The other files of the engine's resource directory
export const dataFiles = [modelData, "1.data", "2.data", "8.data"];
// Accepted so that a licence shipped with the model does not fail the upload. Never written to disk.
const document = /^[A-Za-z0-9_ .-]{0,60}(licen[cs]e|eula|readme|notice)[A-Za-z0-9_ .-]{0,60}(\.(txt|md|pdf))?$/i;

export class ArchiveError extends Error {}

const require_ = (ok, message) => {
	if (!ok) throw new ArchiveError(message);
};

const whitespace = new Set([0x20, 0x09, 0x0a, 0x0d]);
const punctuation = new Set([0x7b, 0x7d, 0x5b, 0x5d, 0x2c, 0x3a]);

// Checks JSON syntax in constant memory and remembers the top-level keys and the model version. A large model must not
// be turned into JavaScript objects just to be looked at.
export function createJsonChecker() {
	const stack = [];
	const keys = new Map();
	let expect = "value";
	let token = null; // "string", "escape", "unicode" or "scalar"
	let text = [];
	let isKey = false;
	let hex = 0;
	let key = "";
	let version = null;
	const bad = () => require_(false, `${modelData} is not valid JSON`);

	// The type of each top-level value, by key
	const seen = (type) => {
		if (stack.length === 1 && stack[0] === "{") {
			require_(!keys.has(key), `${modelData} repeats a key`);
			keys.set(key, type);
		}
	};
	const after = () => {
		expect = stack.length ? "commaOrEnd" : "done";
	};
	const endScalar = () => {
		const value = Buffer.from(text).toString("latin1");
		if (!/^(true|false|null|-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?)$/.test(value)) bad();
		token = null;
		after();
	};
	const keep = (byte) => {
		// Only keys of the top-level object and the version are needed
		if (stack.length === 1 && text.length < 200) text.push(byte);
	};
	const endString = () => {
		token = null;
		const value = Buffer.from(text).toString("utf8");
		if (isKey) {
			key = value;
			expect = "colon";
		} else {
			if (stack.length === 1 && key === "model_version") version = value;
			after();
		}
	};

	const structural = (byte) => {
		if (whitespace.has(byte)) return;
		if (expect === "done") bad();
		if (byte === 0x7b || byte === 0x5b) {
			if (expect !== "value" && expect !== "valueOrEnd") bad();
			seen(byte === 0x7b ? "object" : "array");
			require_(stack.length < 100, `${modelData} is nested too deeply`);
			stack.push(byte === 0x7b ? "{" : "[");
			expect = byte === 0x7b ? "keyOrEnd" : "valueOrEnd";
		} else if (byte === 0x7d || byte === 0x5d) {
			const open = byte === 0x7d ? "{" : "[";
			const empty = byte === 0x7d ? "keyOrEnd" : "valueOrEnd";
			if (stack.at(-1) !== open || (expect !== empty && expect !== "commaOrEnd")) bad();
			stack.pop();
			after();
		} else if (byte === 0x2c) {
			if (expect !== "commaOrEnd") bad();
			expect = stack.at(-1) === "{" ? "key" : "value";
		} else if (byte === 0x3a) {
			if (expect !== "colon") bad();
			expect = "value";
		} else if (byte === 0x22) {
			isKey = expect === "key" || expect === "keyOrEnd";
			if (!isKey && expect !== "value" && expect !== "valueOrEnd") bad();
			if (!isKey) seen("string");
			token = "string";
			text = [];
		} else {
			if (expect !== "value" && expect !== "valueOrEnd") bad();
			seen("scalar");
			token = "scalar";
			text = [byte];
		}
	};

	return {
		write(chunk) {
			for (let i = 0; i < chunk.length; i++) {
				const byte = chunk[i];
				if (token === "string") {
					if (byte === 0x22) endString();
					else if (byte === 0x5c) {
						keep(byte);
						token = "escape";
					} else {
						if (byte < 0x20) bad();
						keep(byte);
					}
				} else if (token === "escape") {
					keep(byte);
					if (byte === 0x75) {
						token = "unicode";
						hex = 4;
					} else if ('"\\/bfnrt'.includes(String.fromCharCode(byte))) token = "string";
					else bad();
				} else if (token === "unicode") {
					keep(byte);
					if (!/[0-9a-fA-F]/.test(String.fromCharCode(byte))) bad();
					if (--hex === 0) token = "string";
				} else if (token === "scalar") {
					if (whitespace.has(byte) || punctuation.has(byte)) {
						endScalar();
						structural(byte);
					} else {
						require_(text.length < 64, `${modelData} is not valid JSON`);
						text.push(byte);
					}
				} else structural(byte);
			}
		},
		end() {
			if (token === "scalar") endScalar();
			if (token || expect !== "done") bad();
			return { keys, version };
		},
	};
}

const field = (block, start, length) => {
	const bytes = block.subarray(start, start + length);
	const end = bytes.indexOf(0);
	return bytes.subarray(0, end === -1 ? length : end).toString("latin1");
};

function octal(block, start, length) {
	const value = field(block, start, length).trim();
	require_(/^[0-7]+$/.test(value), "Damaged tar header");
	return Number.parseInt(value, 8);
}

function header(block) {
	const expected = octal(block, 148, 8);
	let sum = 0;
	for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : block[i];
	require_(sum === expected, "Damaged tar header");
	const prefix = field(block, 257, 5) === "ustar" && block[262] === 0 ? field(block, 345, 155) : "";
	const name = field(block, 0, 100);
	return {
		name: prefix ? `${prefix}/${name}` : name,
		size: octal(block, 124, 12),
		type: String.fromCharCode(block[156] || 0x30),
	};
}

// pax records may carry timestamps and attributes. One that renames or resizes the next entry is refused.
function checkPax(data) {
	for (const line of data.toString("utf8").split("\n"))
		require_(!/^\d+ (path|linkpath|size)=/.test(line), "Unsupported tar extension");
}

function createTarReader(directory) {
	const files = [];
	let pending = Buffer.alloc(0);
	let entry = null;
	let ended = false;
	let version = null;
	const names = new Set();

	function start(block) {
		const info = header(block);
		if (info.type === "x" || info.type === "g") {
			require_(info.size <= 4096, "Unsupported tar extension");
			return { ...info, left: info.size, pad: (512 - (info.size % 512)) % 512, pax: [] };
		}
		let name = info.name;
		while (name.startsWith("./")) name = name.slice(2);
		if (info.type === "5") {
			require_((name === "" || name === ".") && info.size === 0, "The archive must not contain directories");
			return null;
		}
		require_(info.type === "0", "The archive may only contain regular files (no links or devices)");
		require_(!name.includes("/") && !name.includes("\\") && !name.includes(".."), `Unsafe path: ${info.name}`);
		const data = dataFiles.includes(name);
		require_(data || document.test(name), `Unexpected file in the archive: ${name.slice(0, 120)}`);
		require_(!names.has(name), `The archive contains ${name} twice`);
		names.add(name);
		return {
			name,
			size: info.size,
			left: info.size,
			pad: (512 - (info.size % 512)) % 512,
			data,
			hash: createHash("sha256"),
			json: data ? createJsonChecker() : null,
			fd: data && directory ? openSync(join(directory, name), "wx", 0o600) : null,
		};
	}

	function finish() {
		if (entry.pax) checkPax(Buffer.concat(entry.pax));
		else if (entry.data) {
			const { keys, version: found } = entry.json.end();
			if (entry.name === modelData) {
				require_(found, `${modelData} has no model_version`);
				require_(keys.get("waap_signatures") === "object", `${modelData} has no waap_signatures`);
				version = found.slice(0, 120);
			}
			files.push({ name: entry.name, size: entry.size, sha256: entry.hash.digest("hex") });
		}
		if (entry.fd !== null && entry.fd !== undefined) closeSync(entry.fd);
		entry = null;
	}

	return {
		write(chunk) {
			pending = pending.length ? Buffer.concat([pending, chunk]) : chunk;
			let offset = 0;
			while (offset < pending.length) {
				if (ended) {
					require_(
						pending.subarray(offset).every((byte) => byte === 0),
						"Data after the end of the archive",
					);
					offset = pending.length;
				} else if (entry?.left) {
					const part = pending.subarray(offset, offset + Math.min(entry.left, pending.length - offset));
					if (entry.pax) entry.pax.push(Buffer.from(part));
					else {
						entry.hash.update(part);
						entry.json?.write(part);
						if (entry.fd !== null) writeSync(entry.fd, part);
					}
					entry.left -= part.length;
					offset += part.length;
				} else if (entry?.pad) {
					const skip = Math.min(entry.pad, pending.length - offset);
					entry.pad -= skip;
					offset += skip;
				} else if (entry) finish();
				else {
					if (pending.length - offset < 512) break;
					const block = pending.subarray(offset, offset + 512);
					offset += 512;
					if (block.every((byte) => byte === 0)) ended = true;
					else entry = start(block);
				}
			}
			pending = pending.subarray(offset);
		},
		end() {
			if (entry && !entry.left && !entry.pad) finish();
			require_(ended && !entry && !pending.length, "The archive is truncated");
			require_(version !== null, `The archive does not contain ${modelData}`);
			return { files, version };
		},
		close() {
			if (entry?.fd !== null && entry?.fd !== undefined) closeSync(entry.fd);
		},
	};
}

// Reads an archive from `source` (a stream or iterable of Buffers). With `directory`, the data files are written there;
// it must be empty. Returns the compressed checksum and what the archive holds.
export async function readArchive(source, { directory, limit = archiveLimit, unpacked = unpackedLimit } = {}) {
	const hash = createHash("sha256");
	const reader = createTarReader(directory);
	let size = 0;
	let total = 0;
	try {
		await pipeline(
			source,
			async function* (chunks) {
				for await (const chunk of chunks) {
					size += chunk.length;
					require_(size <= limit, `The archive is larger than ${limit / 1048576} MB`);
					hash.update(chunk);
					yield chunk;
				}
			},
			createGunzip(),
			async (chunks) => {
				for await (const chunk of chunks) {
					total += chunk.length;
					require_(total <= unpacked, `The archive unpacks to more than ${unpacked / 1048576} MB`);
					reader.write(chunk);
				}
			},
		);
		return { ...reader.end(), sha256: hash.digest("hex"), size, unpacked: total };
	} catch (err) {
		if (err.code?.startsWith("Z_")) throw new ArchiveError("Not a valid gzip archive");
		throw err;
	} finally {
		reader.close();
	}
}
