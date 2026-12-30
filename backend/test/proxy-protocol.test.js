import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { applyProxyProtocol, proxyProtocolSettings, twin } from "../lib/ha-proxy-protocol.js";

const settings = { trusted: ["10.0.0.5/32"], http: 8080, https: 8443 };
const host = `map $scheme $x { https "y"; }
server {
  listen 80;
  #listen [::]:80;
  listen 443 ssl;
  listen [::]:443 ssl;
  listen 9000;
  server_name app.test;
}
`;

test("PROXY protocol is opt-in", () => {
	assert.equal(proxyProtocolSettings({}), null);
	assert.equal(proxyProtocolSettings({ NPM_PROXY_PROTOCOL_TRUSTED: " " }), null);
	assert.deepEqual(applyProxyProtocol("/nonexistent", null, {}), []);
});

test("settings are validated", () => {
	const env = { NPM_PROXY_PROTOCOL_TRUSTED: "10.0.0.5/32, fd7a::1" };
	assert.deepEqual(proxyProtocolSettings(env), { trusted: ["10.0.0.5/32", "fd7a::1"], http: 8080, https: 8443 });
	for (const trusted of ["0.0.0.0/0", "::/0", "10.0.0.0/00", "cdn", "10.0.0.1; deny all"])
		assert.throws(() => proxyProtocolSettings({ NPM_PROXY_PROTOCOL_TRUSTED: trusted }), /TRUSTED/);
	for (const port of ["80", "443", "81", "8089", "0", "70000", "8443x"])
		assert.throws(() => proxyProtocolSettings({ ...env, NPM_PROXY_PROTOCOL_HTTPS_PORT: port }), /HTTPS_PORT/);
	assert.throws(() => proxyProtocolSettings({ ...env, NPM_PROXY_PROTOCOL_HTTPS_PORT: "8080" }), /differ/);
	assert.throws(() => proxyProtocolSettings({ NPM_PROXY_PROTOCOL_HTTP_PORT: "8080" }), /need/);
});

test("the twin listens only on the PROXY ports and is restricted first", () => {
	const text = twin(host, settings, ["CF-Connecting-IP"]);
	assert.deepEqual(
		text.match(/^\s*listen [^;]+;/gm).map((line) => line.trim()),
		["listen 8080 proxy_protocol;", "listen 8443 ssl proxy_protocol;", "listen [::]:8443 ssl proxy_protocol;"],
	);
	assert.match(text, /server \{\n {2}set_real_ip_from 10\.0\.0\.5\/32;\n {2}real_ip_header proxy_protocol;/);
	assert.match(text, /if \(\$npm_proxy_protocol_peer = 0\) \{ return 444; \}/);
	assert.match(text, /more_clear_input_headers X-Forwarded-For X-Real-IP CF-Connecting-IP;/);
});

test("a listener is never published without its restriction", () => {
	assert.throws(() => twin("upstream x { } listen 80;", settings), /layout/);
});

test("hosts keep their original listeners and busy ports are refused", (t) => {
	const dir = mkdtempSync(join(tmpdir(), "npm-pp-"));
	t.after(() => rmSync(dir, { recursive: true }));
	for (const name of ["proxy_host", "default_host", "stream"])
		mkdirSync(join(dir, "compiled", name), { recursive: true });
	const file = join(dir, "compiled", "proxy_host", "1.conf");
	const fallback = join(dir, "default.conf");
	writeFileSync(file, host);
	writeFileSync(fallback, "server {\n\tlisten 80;\n}\n");
	const lines = applyProxyProtocol(dir, settings, { fallback });
	assert.deepEqual(lines, ["geo $realip_remote_addr $npm_proxy_protocol_peer { default 0; 10.0.0.5/32 1; }"]);
	assert.ok(readFileSync(file, "utf8").startsWith(host));
	assert.match(readFileSync(join(dir, "compiled", "default_host", "0-proxy-protocol.conf"), "utf8"), /8080/);

	writeFileSync(join(dir, "compiled", "stream", "1.conf"), "server {\n  listen 8443 reuseport;\n}\n");
	assert.throws(() => applyProxyProtocol(dir, settings, { fallback }), /already in use/);
});
