/**
 * The default `fetch` for the agent check: the public internet and nothing
 * else. A delegation certificate names its owner's handle domain, and that
 * domain's manifest names a resolve URL, so the presenter chooses where the
 * service connects. Every request therefore goes:
 *
 *  - over `https:` on port 443, with no user name or password in the URL;
 *  - to a DNS name (no IP literal, `localhost`, `.local`, `.internal` or
 *    `.home.arpa`) whose every address is public, connected to the address
 *    that was checked so DNS cannot change in between;
 *  - without following redirects (a 3xx is answered as it is);
 *  - within 5 seconds and 64 KiB.
 *
 * Anything else throws, and the agent check treats a throw as no answer.
 */

import { lookup } from "node:dns/promises";
import { request } from "node:https";
import { isIP, type LookupFunction } from "node:net";

const TIMEOUT_MS = 5000;

/** What reaches the network; tests replace it. */
export interface PublicFetchDeps {
	timeoutMs: number;
	resolve(hostname: string): Promise<{ address: string; family: number }[]>;
	request: typeof request;
}

const nodeDeps: PublicFetchDeps = {
	request,
	resolve: (hostname) => lookup(hostname, { all: true, verbatim: true }),
	timeoutMs: TIMEOUT_MS,
};
const MAX_BYTES = 64 * 1024;
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PRIVATE_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa"];

interface Address {
	address: string;
	family: 4 | 6;
}

function publicHostname(hostname: string): boolean {
	const labels = hostname.split(".");
	return (
		isIP(hostname) === 0 &&
		hostname.length <= 253 &&
		labels.length >= 2 &&
		labels.every((label) => DOMAIN_LABEL.test(label)) &&
		hostname !== "localhost" &&
		!PRIVATE_SUFFIXES.some((suffix) => hostname.endsWith(suffix))
	);
}

function ipv4Bytes(address: string): number[] | null {
	return isIP(address) === 4 ? address.split(".").map(Number) : null;
}

function ipv6Bytes(address: string): number[] | null {
	if (isIP(address) !== 6) return null;
	let value = (address.split("%")[0] ?? "").toLowerCase();
	const tail = /(\d+\.\d+\.\d+\.\d+)$/.exec(value)?.[1];
	if (tail) {
		const [a = 0, b = 0, c = 0, d = 0] = ipv4Bytes(tail) ?? [];
		value = value.replace(
			tail,
			`${(a * 256 + b).toString(16)}:${(c * 256 + d).toString(16)}`,
		);
	}
	const [left = "", right = ""] = value.split("::");
	const head = left ? left.split(":") : [];
	const rest = right ? right.split(":") : [];
	const groups = value.includes("::")
		? [
				...head,
				...Array.from({ length: 8 - head.length - rest.length }, () => "0"),
				...rest,
			]
		: head;
	if (groups.length !== 8) return null;
	return groups.flatMap((group) => {
		const number = Number.parseInt(group, 16);
		return [Math.floor(number / 256), number % 256];
	});
}

function inPrefix(bytes: number[], prefix: number[], bits: number): boolean {
	let remaining = bits;
	for (let index = 0; remaining > 0; index += 1) {
		const width = Math.min(8, remaining);
		const divisor = 2 ** (8 - width);
		if (
			Math.floor((bytes[index] ?? 0) / divisor) !==
			Math.floor((prefix[index] ?? 0) / divisor)
		) {
			return false;
		}
		remaining -= width;
	}
	return true;
}

const BLOCKED_IPV4: [string, number][] = [
	["0.0.0.0", 8],
	["10.0.0.0", 8],
	["100.64.0.0", 10],
	["127.0.0.0", 8],
	["169.254.0.0", 16],
	["172.16.0.0", 12],
	["192.0.0.0", 24],
	["192.0.2.0", 24],
	["192.88.99.0", 24],
	["192.168.0.0", 16],
	["198.18.0.0", 15],
	["198.51.100.0", 24],
	["203.0.113.0", 24],
	["224.0.0.0", 4],
	["240.0.0.0", 4],
];

const BLOCKED_IPV6: [string, number][] = [
	["64:ff9b:1::", 48],
	["100::", 64],
	["2001::", 23],
	["2001:db8::", 32],
	["3fff::", 20],
];

/** Public unicast only: no loopback, private, link-local, CGNAT, multicast or reserved range. */
export function isPublicAddress(address: string): boolean {
	const v4 = ipv4Bytes(address);
	if (v4) {
		return !BLOCKED_IPV4.some(([network, bits]) =>
			inPrefix(v4, ipv4Bytes(network) ?? [], bits),
		);
	}
	const v6 = ipv6Bytes(address);
	if (!v6) return false;
	// IPv4-mapped and 6to4 addresses are as safe as the IPv4 address inside.
	if (inPrefix(v6, ipv6Bytes("::ffff:0:0") ?? [], 96)) {
		return isPublicAddress(v6.slice(12).join("."));
	}
	if (inPrefix(v6, ipv6Bytes("2002::") ?? [], 16)) {
		return isPublicAddress(v6.slice(2, 6).join("."));
	}
	// Only global unicast (2000::/3) is routable on the public internet.
	return (
		inPrefix(v6, ipv6Bytes("2000::") ?? [], 3) &&
		!BLOCKED_IPV6.some(([network, bits]) =>
			inPrefix(v6, ipv6Bytes(network) ?? [], bits),
		)
	);
}

/**
 * Bun and Node 20+ ask a socket `lookup` for a list; answering one address
 * there fails every request, so both shapes answer the checked address.
 */
function pinned(selected: Address): LookupFunction {
	return (_host, options, callback) => {
		if (options.all) {
			(callback as unknown as (error: null, list: Address[]) => void)(null, [
				selected,
			]);
			return;
		}
		callback(null, selected.address, selected.family);
	};
}

/** Only the content type crosses over: nothing here reads another header. */
function contentType(headers: {
	[name: string]: string | string[] | undefined;
}): Record<string, string> {
	const value = headers["content-type"];
	return typeof value === "string" ? { "content-type": value } : {};
}

function send(
	deps: PublicFetchDeps,
	url: URL,
	address: Address,
	method: string,
	headers: Record<string, string>,
	body: string | undefined,
	signal: AbortSignal,
): Promise<Response> {
	return new Promise((resolve, reject) => {
		const outgoing = deps.request({
			signal,
			agent: false,
			headers: {
				...headers,
				...(body === undefined
					? {}
					: { "content-length": String(Buffer.byteLength(body)) }),
				host: url.hostname,
			},
			hostname: url.hostname,
			lookup: pinned(address),
			method,
			path: `${url.pathname}${url.search}`,
			port: 443,
			protocol: "https:",
			servername: url.hostname,
		});
		outgoing.on("response", (incoming) => {
			const chunks: Buffer[] = [];
			let size = 0;
			incoming.on("data", (chunk: Buffer) => {
				size += chunk.length;
				if (size > MAX_BYTES) {
					incoming.destroy(new Error("response too large"));
					return;
				}
				chunks.push(chunk);
			});
			incoming.on("end", () => {
				const status = incoming.statusCode ?? 0;
				// A Response cannot carry 1xx; anything outside 200-599 is no answer.
				if (status < 200 || status > 599) {
					reject(new Error("unexpected status"));
					return;
				}
				// A Response refuses a body with 204, 205 or 304, and throws for a
				// status it does not accept: neither may escape this listener.
				try {
					resolve(
						new Response(
							status === 204 || status === 205 || status === 304
								? null
								: Buffer.concat(chunks),
							{ headers: contentType(incoming.headers), status },
						),
					);
				} catch (error) {
					reject(error);
				}
			});
			incoming.on("error", reject);
		});
		outgoing.on("error", reject);
		outgoing.end(body);
	});
}

async function guarded(
	deps: PublicFetchDeps,
	input: string | URL | Request,
	init: RequestInit | undefined,
	signal: AbortSignal,
): Promise<Response> {
	if (input instanceof Request) {
		throw new Error("pass a URL, not a Request");
	}
	const url = new URL(input);
	if (
		url.protocol !== "https:" ||
		url.port !== "" ||
		url.username !== "" ||
		url.password !== "" ||
		!publicHostname(url.hostname)
	) {
		throw new Error("not a public HTTPS URL");
	}
	if (init?.body !== undefined && typeof init.body !== "string") {
		throw new Error("only a string body is sent");
	}
	const addresses = await deps.resolve(url.hostname);
	const checked = addresses.map((entry) => ({
		address: entry.address,
		family: entry.family as 4 | 6,
	}));
	// No connection opens once the deadline has passed during the lookup.
	signal.throwIfAborted();
	const first = checked[0];
	if (
		!first ||
		checked.some(
			(entry) =>
				isIP(entry.address) !== entry.family || !isPublicAddress(entry.address),
		)
	) {
		throw new Error("the name does not resolve to public addresses only");
	}
	return await send(
		deps,
		url,
		first,
		init?.method ?? "GET",
		Object.fromEntries(new Headers(init?.headers).entries()),
		init?.body ?? undefined,
		signal,
	);
}

/** A `fetch` for the public internet only, with its own network; see the module comment. */
export function createPublicFetch(deps: PublicFetchDeps): typeof fetch {
	return ((input, init) => {
		// One deadline for DNS, connect and body. When it fires the request is
		// aborted, so its socket closes rather than running on unobserved.
		const controller = new AbortController();
		let timer: ReturnType<typeof setTimeout> | undefined;
		const deadline = new Promise<never>((_, reject) => {
			timer = setTimeout(() => {
				const error = new Error("timed out");
				controller.abort(error);
				reject(error);
			}, deps.timeoutMs);
		});
		return Promise.race([
			guarded(deps, input, init, controller.signal),
			deadline,
		]).finally(() => clearTimeout(timer));
	}) as typeof fetch;
}

/** A `fetch` for the public internet only; see the module comment. */
export const publicFetch = createPublicFetch(nodeDeps);
