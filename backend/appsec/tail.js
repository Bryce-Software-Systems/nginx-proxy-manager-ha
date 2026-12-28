// Follows the agent's log files, which it rotates, and hands over complete lines.
import { closeSync, openSync, readdirSync, readSync, statSync } from "node:fs";
import { join } from "node:path";

export function createTail(directory, pattern, onLine) {
	const files = new Map();
	return () => {
		let names;
		try {
			names = readdirSync(directory).filter((name) => pattern.test(name));
		} catch {
			return;
		}
		const present = new Set();
		for (const name of names) {
			const file = join(directory, name);
			let fd;
			try {
				const stat = statSync(file);
				present.add(stat.ino);
				const state = files.get(stat.ino) ?? { offset: 0, rest: "" };
				files.set(stat.ino, state);
				if (stat.size < state.offset) Object.assign(state, { offset: 0, rest: "" });
				if (stat.size === state.offset) continue;
				// Never read more than 4 MiB per file in one pass
				const length = Math.min(stat.size - state.offset, 4 * 1024 * 1024);
				const chunk = Buffer.alloc(length);
				fd = openSync(file, "r");
				const read = readSync(fd, chunk, 0, length, state.offset);
				state.offset += read;
				const lines = (state.rest + chunk.toString("utf8", 0, read)).split("\n");
				state.rest = lines.pop().slice(-65536);
				lines.forEach(onLine);
			} catch {
				// Rotated while reading; picked up on the next pass
			} finally {
				if (fd !== undefined) closeSync(fd);
			}
		}
		for (const inode of files.keys()) if (!present.has(inode)) files.delete(inode);
	};
}
