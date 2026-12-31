// A loopback door to one PostgreSQL database for the tuning service. That service publishes its configuration, database
// password included, on an unauthenticated port, so it is given a token that only works here. The sidecar
// authenticates to the database instead, with the same TLS settings as everything else.
import { timingSafeEqual } from "node:crypto";
import { createServer } from "node:net";
import pg from "pg";

const sslRequest = 80877103;
const protocol = 196608;

const message = (type, body) => {
	const head = Buffer.alloc(5);
	head.write(type);
	head.writeInt32BE(body.length + 4, 1);
	return Buffer.concat([head, body]);
};
const int32 = (...values) => {
	const buffer = Buffer.alloc(values.length * 4);
	for (const [i, value] of values.entries()) buffer.writeInt32BE(value, i * 4);
	return buffer;
};
const parameter = (name, value) => message("S", Buffer.from(`${name}\0${value}\0`));

export function createProxy(connection, token) {
	return createServer((socket) => {
		let received = Buffer.alloc(0);
		let client;
		const close = () => {
			socket.destroy();
			client?.connection.stream.destroy();
		};
		socket.on("error", close);
		socket.on("close", close);

		async function open() {
			client = new pg.Client(connection);
			client.on("error", close);
			await client.connect();
			// The service only reads
			await client.query(
				"SET datestyle = 'ISO, MDY'; SET timezone = 'UTC'; SET default_transaction_read_only = on",
			);
			const upstream = client.connection.stream;
			// From here on the bytes pass unchanged
			upstream.removeAllListeners("data");
			socket.write(
				Buffer.concat([
					message("R", int32(0)),
					parameter("server_version", "16.0"),
					parameter("server_encoding", "UTF8"),
					parameter("client_encoding", "UTF8"),
					parameter("DateStyle", "ISO, MDY"),
					parameter("integer_datetimes", "on"),
					parameter("standard_conforming_strings", "on"),
					parameter("TimeZone", "UTC"),
					message("K", int32(0, 0)),
					message("Z", Buffer.from("I")),
				]),
			);
			upstream.on("close", close);
			upstream.pipe(socket);
			socket.pipe(upstream);
			socket.resume();
		}

		let started = false;
		// One startup packet, then the token as a cleartext password
		const startup = (chunk) => {
			received = Buffer.concat([received, chunk]);
			const header = started ? 5 : 8;
			if (received.length < header) return;
			const length = received.readInt32BE(started ? 1 : 0) + (started ? 1 : 0);
			if (length < header || length > 4096) return close();
			if (received.length < length) return;
			const packet = received.subarray(0, length);
			received = received.subarray(length);
			if (!started) {
				const code = packet.readInt32BE(4);
				if (code === sslRequest) return socket.write("N");
				if (code !== protocol) return close();
				started = true;
				return socket.write(message("R", int32(3)));
			}
			const given = packet.subarray(5, -1);
			const expected = Buffer.from(token);
			if (packet[0] !== 0x70 || given.length !== expected.length || !timingSafeEqual(given, expected))
				return close();
			socket.off("data", startup);
			socket.pause();
			open().catch(close);
		};
		socket.on("data", startup);
	});
}
