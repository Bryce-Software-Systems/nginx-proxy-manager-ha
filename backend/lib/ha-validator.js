import { spawn } from "node:child_process";
import { closeSync, openSync } from "node:fs";

// Nginx modules can write to fd 0 while testing a new configuration. If
// execFile supplies an unread socket for stdin, those writes can block.
// No input is needed for validation: hand the child /dev/null instead.
export function runValidator(command, args, timeout = 30000) {
	return new Promise((resolve, reject) => {
		// Open read/write: unlike the default read-only ignored stdin, a module
		// writing to this descriptor can discard its output without EBADF.
		const stdin = openSync("/dev/null", "r+");
		let child;
		try {
			child = spawn(command, args, {
				stdio: [stdin, "pipe", "pipe"],
				timeout,
				killSignal: "SIGKILL",
			});
		} finally {
			closeSync(stdin);
		}
		// Drain both output streams without storing potentially sensitive config.
		child.stdout.resume();
		child.stderr.resume();
		child.once("error", () => reject(new Error("HA Nginx candidate validation failed to start")));
		child.once("close", (code, signal) => {
			if (code === 0) resolve();
			else if (child.killed && signal === "SIGKILL") {
				reject(new Error("HA Nginx candidate validation timed out"));
			} else {
				reject(new Error("HA Nginx candidate validation failed"));
			}
		});
	});
}
