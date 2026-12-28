// Static checks of the properties an upstream merge could silently undo. Run from the repository root.
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";

const { load } = createRequire(`${process.cwd()}/backend/`)("js-yaml");
const git = (...args) => execFileSync("git", args, { encoding: "utf8" }).trim();
const read = (file) => readFileSync(file, "utf8");
const lines = (text) => text.split("\n").filter(Boolean);
const failures = [];
const check = (ok, message) => ok || failures.push(message);

const baseline = Object.fromEntries(
	lines(read("scripts/upstream/baseline"))
		.filter((line) => !line.startsWith("#"))
		.map((line) => line.split("=")),
);
const upstream = baseline.UPSTREAM_COMMIT;

// Attribution and licence
check(
	git("diff", "--name-only", upstream, "--", "LICENSE") === "",
	"LICENSE differs from upstream",
);
check(
	read(".version").trim() === baseline.UPSTREAM_VERSION,
	".version differs from the recorded upstream version",
);

// Every upstream file the fork changes, removes or renames is listed with a reason
const changed = new Set(
	lines(
		git("diff", "--name-only", "--no-renames", "--diff-filter=MD", upstream),
	).filter((file) => !file.endsWith("yarn.lock")),
);
const inventory = new Set(
	lines(read("scripts/upstream/inventory.tsv"))
		.filter((line) => !line.startsWith("#"))
		.map((line) => line.split("\t")[0]),
);
for (const file of changed)
	check(
		inventory.has(file),
		`${file}: modified but not in scripts/upstream/inventory.tsv`,
	);
for (const file of inventory)
	check(
		changed.has(file),
		`${file}: listed in the inventory but no longer differs`,
	);

// No new automation
for (const file of readdirSync(".github/workflows"))
	check(
		["publish.yml", "stale.yml"].includes(file),
		`.github/workflows/${file}: unexpected workflow`,
	);

// Deployments keep everything but the database in memory
for (const file of [
	"docker/ha/compose.yml",
	"docker/ha/compose.standalone.yml",
	"docker/ha/stack.yml",
]) {
	const doc = load(read(file));
	for (const [name, volume] of Object.entries(doc.volumes ?? {})) {
		if (file.endsWith("standalone.yml") && name === "postgres") continue; // the database itself
		check(
			volume?.driver_opts?.type === "tmpfs",
			`${file}: volume ${name} is persistent`,
		);
	}
	const npm = doc.services?.npm;
	if (!npm?.image) continue;
	const data = [
		...(npm.tmpfs ?? []),
		...(npm.volumes ?? [])
			.filter((v) => v.type === "tmpfs")
			.map((v) => v.target),
	];
	check(
		data.some((entry) => entry.split(":")[0] === "/data"),
		`${file}: /data of the npm service is not tmpfs`,
	);
}

// Text the HA code edits or relies on
const anchors = {
	"docker/rootfs/etc/nginx/nginx.conf": [
		/^http \{$/m,
		/real_ip_header X-Real-IP;/,
		/include \/etc\/nginx\/modules\/\*\.conf;/,
	],
	"docker/rootfs/etc/nginx/conf.d/production.conf.template": [/^server \{$/m],
	"docker/rootfs/etc/nginx/conf.d/include/letsencrypt-acme-challenge.conf": [
		/root \/data\/letsencrypt-acme-challenge;/,
	],
};
for (const [file, patterns] of Object.entries(anchors))
	for (const pattern of patterns)
		check(pattern.test(read(file)), `${file}: missing ${pattern}`);

// Data written outside the captured directories would be lost with the container
const known = [
	".ha",
	"access",
	"custom_ssl",
	"database.sqlite",
	"keys.json",
	"letsencrypt-acme-challenge",
	"logs",
	"nginx",
];
const paths = git(
	"grep",
	"-h",
	"-o",
	"-E",
	"[\"'`]/data/[A-Za-z0-9_.-]+",
	"--",
	"backend",
	"docker/rootfs/etc/nginx",
	":!backend/test",
);
for (const found of new Set(
	lines(paths).map((match) => match.slice("x/data/".length)),
))
	check(
		known.includes(found),
		`/data/${found}: new data path. Confirm it is captured in PostgreSQL or disposable.`,
	);

// The restricted runtime role needs a grant for every table upstream creates
const grants = read("docker/ha/runtime.sql");
for (const file of readdirSync("backend/migrations")) {
	for (const [, table] of read(`backend/migrations/${file}`).matchAll(
		/createTable\(\s*["'](\w+)["']/g,
	))
		check(
			new RegExp(`\\b${table}\\b`).test(grants),
			`${file}: table ${table} has no grant in docker/ha/runtime.sql`,
		);
}

if (failures.length) {
	console.error(failures.map((failure) => `GUARD  ${failure}`).join("\n"));
	process.exit(1);
}
console.log(
	`Guards passed against upstream ${upstream.slice(0, 8)} (${baseline.UPSTREAM_VERSION})`,
);
