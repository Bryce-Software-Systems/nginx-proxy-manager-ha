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

const inspected = `  server {
    listen 127.0.0.2:80;
    server_name ${canaryHost};
    access_log off;
    location / { proxy_pass http://127.0.0.2:8091; }
  }
  server {
    listen 127.0.0.2:8091;
    cp-nano-nginx-attachment off;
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

export function instanceConf(conf, appsec, header) {
	if (!/^http \{$/m.test(conf)) throw new Error("Unexpected nginx.conf layout");
	return realIp(conf, header).replace(/^http \{$/m, (line) => `${line}\n${appsec ? inspected : health}`);
}
