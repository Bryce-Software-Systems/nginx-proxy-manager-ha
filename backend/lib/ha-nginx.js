// Additions to the generated nginx.conf of an HA instance: loopback probe servers and the real client address.
// The open-appsec module itself is loaded through /etc/nginx/modules.
import { canaryHost } from "../appsec/policy.js";

// Either of these in any included file would let requests skip inspection
const bypass = /cp-nano-nginx-attachment|ngx_cp_async_mode/;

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

// Behind a tunnel or load balancer the client address arrives in a header that the proxy in front always overwrites,
// for example CF-Connecting-IP. Without this a client could choose its own address by sending X-Real-IP.
function realIp(conf, header) {
	if (!header) return conf;
	if (!/^[A-Za-z0-9-]+$/.test(header)) throw new Error("Invalid NPM_REAL_IP_HEADER");
	return conf.replace("real_ip_header X-Real-IP;", `real_ip_header ${header};`);
}

export function instanceConf(conf, appsec, header, securityFile) {
	if (!/^http \{$/m.test(conf)) throw new Error("Unexpected nginx.conf layout");
	const include = securityFile ? `  include ${securityFile};\n` : "";
	return realIp(conf, header).replace(/^http \{$/m, (line) => `${line}\n${include}${appsec ? inspected : health}`);
}
