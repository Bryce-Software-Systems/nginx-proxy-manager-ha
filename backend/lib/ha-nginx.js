// Additions to the generated nginx.conf of an HA instance: loopback probe servers and the real client address.
// The open-appsec module itself is loaded through /etc/nginx/modules.
import { canaryHost } from "../appsec/policy.js";
import { isCidr } from "../appsec/security.js";

// Any of these in an included file would let requests skip inspection
const bypass = /cp-nano-nginx-attachment|cp-nano-fail-open|ngx_cp_async_mode/;

export const bypassesInspection = (text) => bypass.test(text);

const health = `  server {
    listen 127.0.0.2:8091;
    access_log off;
    location / { return 200 "ok\\n"; }
  }
`;

// Inspection is off unless a server switches it on. The canary proves this instance's agent is enforcing; the
// 127.0.0.3 server carries the agent's learning storage requests, which only use port 80.
const inspected = `  cp-nano-nginx-attachment off;
  server {
    listen 127.0.0.2:80;
    server_name ${canaryHost};
    cp-nano-nginx-attachment on;
    access_log off;
    location / { proxy_pass http://127.0.0.2:8091; }
  }
  server {
    listen 127.0.0.3:80;
    access_log off;
    client_max_body_size 32m;
    location /api/ { proxy_pass http://127.0.0.1:8190; proxy_set_header Host $host; }
  }
  server {
    listen 127.0.0.2:8091;
    access_log off;
    location / { return 200 "ok\\n"; }
  }
`;

// Upstream trusts X-Real-IP from every private network, so anything that reaches the proxy from one can choose its
// client address and get past rate limits, address lists and access lists. Here forwarding headers are believed only
// from proxies the operator names, and are removed otherwise.
const realIpBlock =
	/^[\t ]*(set_real_ip_from [^;]+;|include conf\.d\/include\/ip_ranges\[\.\]conf;|real_ip_header [^;]+;|real_ip_recursive [^;]+;)[^\n]*\n/gm;

function realIp(conf, { header, proxies = "" } = {}) {
	if (header && !/^[A-Za-z0-9-]+$/.test(header)) throw new Error("Invalid NPM_REAL_IP_HEADER");
	const trusted = proxies
		.split(",")
		.map((item) => item.trim())
		.filter(Boolean);
	if (trusted.some((item) => item !== "cdn" && !isCidr(item))) throw new Error("Invalid NPM_TRUSTED_PROXIES");
	if (header && !trusted.length) throw new Error("NPM_REAL_IP_HEADER needs NPM_TRUSTED_PROXIES");
	const stripped = conf.replace(realIpBlock, "");
	if (stripped === conf) throw new Error("Unexpected nginx.conf layout");
	const lines = trusted.length
		? [
				// cdn: the Cloudflare and CloudFront ranges NPM maintains
				...trusted.map((item) =>
					item === "cdn" ? "include conf.d/include/ip_ranges[.]conf;" : `set_real_ip_from ${item};`,
				),
				`real_ip_header ${header || "X-Real-IP"};`,
				"real_ip_recursive on;",
			]
		: ["more_clear_input_headers X-Forwarded-For X-Real-IP;"];
	return stripped.replace(/^http \{$/m, (opening) => `${opening}\n${lines.map((line) => `  ${line}`).join("\n")}`);
}

export function instanceConf(conf, appsec, client, securityFile, extra = []) {
	if (!/^http \{$/m.test(conf)) throw new Error("Unexpected nginx.conf layout");
	const include = [...(securityFile ? [`include ${securityFile};`] : []), ...extra]
		.map((line) => `  ${line}\n`)
		.join("");
	return realIp(conf, client).replace(/^http \{$/m, (line) => `${line}\n${include}${appsec ? inspected : health}`);
}
