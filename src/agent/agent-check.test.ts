/**
 * The agent check end to end: the agent side (`presentAgentPermission`, the
 * SDK's own `AuthFetch`) against the service side (`createAgentCheck` behind
 * the reference BRC-104 server, `@bsv/auth-express-middleware`).
 *
 * Every certificate, signature and field encryption is real, and every key is
 * fresh. Only the network beyond the service is a fixture: the owner's handle
 * host, WhatsOnChain's spent index and Sigma's permission status, served by
 * the `fetch` the check is given.
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import type { Server } from "node:http";
import {
	type AuthRequest,
	createAuthMiddleware,
} from "@bsv/auth-express-middleware";
import {
	MasterCertificate,
	PrivateKey,
	ProtoWallet,
	type WalletInterface,
} from "@bsv/sdk";
import express from "express";
import {
	type AgentCheckResult,
	type AgentPermission,
	createAgentCheck,
	presentAgentPermission,
	serviceIdentityKey,
} from "./index.js";
import {
	createPublicFetch,
	isPublicAddress,
	type PublicFetchDeps,
} from "./public-fetch.js";

const DELEGATION_TYPE = "30kchAJIGfLxzCNloCJNLI3AtkgA8UbkxlXU2Cj4PpA=";
const HANDLE_TYPE = "XgCFdUfxEcI+3xtDjsIuSAjMl5EwzCUjsQc45ds1lC8=";
const ANYONE = new PrivateKey(1).toPublicKey().toString();
const DOMAIN = "owner-host.example";
const HANDLE = "owner";
const DELEGATOR = `@${HANDLE}@${DOMAIN}`;
const SIGMA = "https://sigma.example";
const WOC = "https://api.whatsonchain.com/v1/bsv/main";

const host = PrivateKey.fromRandom();
const owner = PrivateKey.fromRandom();
const agent = PrivateKey.fromRandom();
const service = PrivateKey.fromRandom();
const pub = (key: PrivateKey) => key.toPublicKey().toString();
const wallet = (key: PrivateKey) => new ProtoWallet(key);

let txidCounter = 0;
const outpoint = () => `${(++txidCounter).toString(16).padStart(64, "0")}.0`;
const inADay = () => new Date(Date.now() + 86_400_000).toISOString();

/** WhatsOnChain: every created outpoint exists, and spent ones name a spender. */
const created = new Set<string>();
const spent = new Set<string>();
/** Sigma: serial number to its answer. Unknown serials are not answered. */
const sigmaAnswers = new Map<string, Record<string, unknown>>();
const requests: string[] = [];

async function handleCertificate() {
	const revocation = outpoint();
	created.add(revocation);
	const master = await MasterCertificate.issueCertificateForSubject(
		wallet(host),
		pub(owner),
		{ domain: DOMAIN, handle: HANDLE },
		HANDLE_TYPE,
		async () => revocation,
	);
	const keyring = await MasterCertificate.createKeyringForVerifier(
		wallet(owner),
		pub(host),
		ANYONE,
		master.fields,
		["domain", "handle"],
		master.masterKeyring,
		master.serialNumber,
	);
	return {
		certifier: master.certifier,
		fields: master.fields,
		keyring,
		revocationOutpoint: master.revocationOutpoint,
		serialNumber: master.serialNumber,
		signature: master.signature as string,
		subject: master.subject,
		type: master.type,
	};
}

let handle: Awaited<ReturnType<typeof handleCertificate>>;

/** What Add agent gives the agent: the owner-signed permission and its subject keyring. */
async function permission(
	terms: Record<string, string> = {},
	options: {
		signer?: PrivateKey;
		sigma?: Record<string, unknown>;
		omit?: string[];
	} = {},
) {
	const revocation = outpoint();
	created.add(revocation);
	const signer = options.signer ?? owner;
	const fields: Record<string, string> = {
		delegable: "false",
		delegator: DELEGATOR,
		expiry: inADay(),
		maxDepth: "1",
		perActionCap: "5000",
		scope: "drafts:edit,mint",
		...terms,
	};
	for (const name of options.omit ?? []) delete fields[name];
	const master = await MasterCertificate.issueCertificateForSubject(
		wallet(signer),
		pub(agent),
		fields,
		DELEGATION_TYPE,
		async () => revocation,
	);
	sigmaAnswers.set(
		master.serialNumber,
		options.sigma ?? { revocationOutpoint: revocation, valid: true },
	);
	const signed: AgentPermission = {
		certifier: master.certifier,
		fields: master.fields,
		revocationOutpoint: master.revocationOutpoint,
		serialNumber: master.serialNumber,
		signature: master.signature as string,
		subject: master.subject,
		type: master.type,
	};
	return { permission: signed, subjectKeyring: master.masterKeyring };
}

/** The network beyond the service, as the check's `fetch`. */
const network = (async (input: string | URL | Request, init?: RequestInit) => {
	const url = new URL(String(input));
	requests.push(`${init?.method ?? "GET"} ${url.href}`);
	if (url.href === `https://${DOMAIN}/manifest.json`) {
		return Response.json({
			metanet: {
				handles: { version: "1.0" },
				trust: { publicKey: pub(host) },
			},
		});
	}
	if (
		url.href ===
		`https://${DOMAIN}/.well-known/metanet-handles/resolve?handle=${HANDLE}`
	) {
		return Response.json({
			certificate: handle,
			domain: DOMAIN,
			handle: HANDLE,
			identityKey: pub(owner),
			messagebox: `https://${DOMAIN}/messagebox`,
			metanetHandles: "1.0",
			revoked: false,
			ttl: 60,
		});
	}
	if (url.href === `${SIGMA}/api/brc169/delegations/verify`) {
		const { serialNumber } = JSON.parse(String(init?.body)) as {
			serialNumber: string;
		};
		const answer = sigmaAnswers.get(serialNumber);
		return answer
			? Response.json(answer)
			: Response.json({ error: "not found" }, { status: 404 });
	}
	const spentMatch = /\/tx\/([0-9a-f]{64})\/(\d+)\/spent$/.exec(url.pathname);
	if (url.href.startsWith(WOC) && spentMatch) {
		const point = `${spentMatch[1]}.${spentMatch[2]}`;
		return spent.has(point)
			? Response.json({ txid: "f".repeat(64), vin: 0 })
			: new Response("", { status: 404 });
	}
	const hashMatch = /\/tx\/hash\/([0-9a-f]{64})$/.exec(url.pathname);
	if (url.href.startsWith(WOC) && hashMatch) {
		const txid = hashMatch[1];
		return created.has(`${txid}.0`)
			? Response.json({ txid, vout: [{ n: 0 }] })
			: new Response("", { status: 404 });
	}
	return new Response("", { status: 404 });
}) as typeof fetch;

const check = createAgentCheck({
	fetch: network,
	serviceKey: service.toHex(),
	sigmaUrl: SIGMA,
});

let server: Server;
let base: string;
let lastVerdict: AgentCheckResult | undefined;

beforeAll(async () => {
	handle = await handleCertificate();
	const app = express();
	app.use(express.json());
	app.use(
		createAuthMiddleware({
			wallet: wallet(service) as unknown as WalletInterface,
		}),
	);
	app.post("/api/act", async (req: AuthRequest, res) => {
		const body = req.body as {
			scope: string;
			satoshis?: number;
			spent?: number;
			delegation?: unknown;
		};
		lastVerdict = await check.verify({
			delegation: body.delegation,
			identityKey: req.auth?.identityKey ?? "",
			scope: body.scope,
			...(body.satoshis === undefined ? {} : { satoshis: body.satoshis }),
			...(body.spent === undefined ? {} : { spent: body.spent }),
		});
		if (lastVerdict.ok) {
			res.json({ onBehalfOf: lastVerdict.principalIdentityKey });
		} else {
			res.status(403).json({ error: lastVerdict.code });
		}
	});
	await new Promise<void>((resolve) => {
		server = app.listen(0, "127.0.0.1", () => resolve());
	});
	const address = server.address();
	if (!address || typeof address === "string") throw new Error("no port");
	base = `http://127.0.0.1:${address.port}`;
});

afterAll(() => {
	server?.close();
});

async function present(
	given: Awaited<ReturnType<typeof permission>>,
	body: Record<string, unknown>,
) {
	lastVerdict = undefined;
	const response = await presentAgentPermission({
		agentKey: agent.toHex(),
		body,
		permission: given.permission,
		subjectKeyring: given.subjectKeyring,
		url: `${base}/api/act`,
	});
	return { body: await response.json(), status: response.status };
}

describe("agent and service, end to end", () => {
	test("the agent finds the service's key in the BRC-104 handshake", async () => {
		expect(await serviceIdentityKey(`${base}/api/act`, wallet(agent))).toBe(
			pub(service),
		);
		expect(check.serviceIdentityKey).toBe(pub(service));
	});

	test("a valid permission passes and names the owner", async () => {
		const given = await permission();
		const answer = await present(given, { scope: "drafts:edit" });
		expect(answer).toEqual({
			body: { onBehalfOf: pub(owner) },
			status: 200,
		});
		expect(lastVerdict).toMatchObject({
			agentIdentityKey: pub(agent),
			delegator: DELEGATOR,
			ok: true,
			perActionCap: 5000,
			serialNumber: given.permission.serialNumber,
		});
	});

	test("a spend within the cap passes, over it is refused", async () => {
		const given = await permission();
		expect(
			(await present(given, { satoshis: 5000, scope: "mint" })).status,
		).toBe(200);
		expect(
			(await present(given, { satoshis: 5001, scope: "mint" })).body,
		).toEqual({ error: "CAP_EXCEEDED" });
	});

	test("a spend under a permission with no cap is refused, even under *", async () => {
		for (const scope of ["mint", "*"]) {
			const given = await permission({ scope }, { omit: ["perActionCap"] });
			expect(
				(await present(given, { satoshis: 1, scope: "mint" })).body,
			).toEqual({ error: "CAP_REQUIRED" });
		}
	});

	test("a total cap is enforced against what the permission has spent", async () => {
		const given = await permission(
			{ perActionCap: "3000", totalCap: "5000" },
			{},
		);
		// Needs the running total, and refuses without it.
		expect(
			(await present(given, { satoshis: 1000, scope: "mint" })).body,
		).toEqual({ error: "INVALID_REQUEST" });
		expect(
			(await present(given, { satoshis: 3000, scope: "mint", spent: 1000 }))
				.status,
		).toBe(200);
		expect(lastVerdict).toMatchObject({ perActionCap: 3000, totalCap: 5000 });
		// Within the per-action cap, but past the total.
		expect(
			(await present(given, { satoshis: 3000, scope: "mint", spent: 2001 }))
				.body,
		).toEqual({ error: "CAP_EXCEEDED" });
		// Over the per-action cap even with nothing spent.
		expect(
			(await present(given, { satoshis: 3001, scope: "mint", spent: 0 })).body,
		).toEqual({ error: "CAP_EXCEEDED" });
	});

	test("a total cap alone also caps one action", async () => {
		const given = await permission(
			{ totalCap: "2000" },
			{ omit: ["perActionCap"] },
		);
		expect(
			(await present(given, { satoshis: 2001, scope: "mint", spent: 0 })).body,
		).toEqual({ error: "CAP_EXCEEDED" });
		expect(
			(await present(given, { satoshis: 2000, scope: "mint", spent: 0 }))
				.status,
		).toBe(200);
	});

	test("a scope the owner did not grant is refused", async () => {
		const given = await permission({ scope: "drafts:edit" });
		expect((await present(given, { scope: "mint", satoshis: 1 })).body).toEqual(
			{ error: "ACTION_OUT_OF_SCOPE" },
		);
	});

	test("an expired permission is refused", async () => {
		const given = await permission({
			expiry: new Date(Date.now() - 120_000).toISOString(),
		});
		expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
			error: "EXPIRED",
		});
	});

	test("a permission Sigma says is switched off is refused", async () => {
		const given = await permission({}, { sigma: { valid: false } });
		expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
			error: "SWITCHED_OFF",
		});
	});

	test("Sigma's reasons keep their codes", async () => {
		for (const reason of ["REVOKED", "EXPIRED", "REVOCATION_UNKNOWN"]) {
			const given = await permission({}, { sigma: { reason, valid: false } });
			expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
				error: reason,
			});
		}
	});

	test("no answer from Sigma refuses", async () => {
		const given = await permission();
		sigmaAnswers.delete(given.permission.serialNumber);
		expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
			error: "REVOCATION_UNKNOWN",
		});
	});

	test("Sigma answering for a different off switch refuses", async () => {
		const given = await permission(
			{},
			{ sigma: { revocationOutpoint: `${"e".repeat(64)}.0`, valid: true } },
		);
		expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
			error: "REVOCATION_UNKNOWN",
		});
	});

	test("a permission revoked on chain is refused even while Sigma says on", async () => {
		const given = await permission();
		spent.add(given.permission.revocationOutpoint);
		expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
			error: "REVOKED",
		});
	});

	test("a permission signed by someone the handle does not belong to is refused", async () => {
		const given = await permission({}, { signer: PrivateKey.fromRandom() });
		expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
			error: "ROOT_CERTIFIER_MISMATCH",
		});
	});

	test("a keyring made for another service key is refused", async () => {
		const given = await permission();
		const other = await MasterCertificate.createKeyringForVerifier(
			wallet(agent),
			pub(owner),
			pub(PrivateKey.fromRandom()),
			given.permission.fields,
			Object.keys(given.permission.fields),
			given.subjectKeyring,
			given.permission.serialNumber,
		);
		const verdict = await check.verify({
			delegation: { ...given.permission, keyring: other },
			identityKey: pub(agent),
			scope: "drafts:edit",
		});
		expect(verdict).toMatchObject({ code: "FIELDS_UNREVEALED", ok: false });
	});

	test("a request signed by another key than the subject is refused", async () => {
		const given = await permission();
		const keyring = await MasterCertificate.createKeyringForVerifier(
			wallet(agent),
			pub(owner),
			pub(service),
			given.permission.fields,
			Object.keys(given.permission.fields),
			given.subjectKeyring,
			given.permission.serialNumber,
		);
		const verdict = await check.verify({
			delegation: { ...given.permission, keyring },
			identityKey: pub(PrivateKey.fromRandom()),
			scope: "drafts:edit",
		});
		expect(verdict).toMatchObject({ code: "SUBJECT_MISMATCH", ok: false });
	});

	test("a request that fails locally makes no outbound request", async () => {
		const given = await permission({ scope: "drafts:edit" });
		const before = requests.length;
		await present(given, { satoshis: 1, scope: "mint" });
		expect(requests.length).toBe(before);
	});
});

describe("options", () => {
	test("a bad service key or Sigma address is refused at once", () => {
		expect(() =>
			createAgentCheck({ serviceKey: ` ${service.toHex()}`, sigmaUrl: SIGMA }),
		).toThrow("serviceKey");
		expect(() =>
			createAgentCheck({
				serviceKey: service.toHex(),
				sigmaUrl: `${SIGMA}/api`,
			}),
		).toThrow("sigmaUrl");
	});
});

describe("the public fetch deadline", () => {
	test("a lookup that outlasts the deadline never opens a connection", async () => {
		let requested = 0;
		const deps: PublicFetchDeps = {
			request: (() => {
				requested += 1;
				throw new Error("must not connect");
			}) as unknown as PublicFetchDeps["request"],
			resolve: () =>
				new Promise((resolve) =>
					setTimeout(
						() => resolve([{ address: "93.184.216.34", family: 4 }]),
						80,
					),
				),
			timeoutMs: 20,
		};
		await expect(
			createPublicFetch(deps)("https://slow.example.com/x"),
		).rejects.toThrow("timed out");
		await new Promise((resolve) => setTimeout(resolve, 120));
		expect(requested).toBe(0);
	});

	test("a request still open at the deadline is aborted", async () => {
		let signal: AbortSignal | undefined;
		const deps: PublicFetchDeps = {
			request: ((options: { signal?: AbortSignal }) => {
				signal = options.signal;
				// A request that never answers.
				return {
					end: () => undefined,
					on: () => undefined,
				};
			}) as unknown as PublicFetchDeps["request"],
			resolve: () => Promise.resolve([{ address: "93.184.216.34", family: 4 }]),
			timeoutMs: 20,
		};
		await expect(
			createPublicFetch(deps)("https://hangs.example.com/x"),
		).rejects.toThrow("timed out");
		expect(signal?.aborted).toBe(true);
	});
});

describe("public addresses", () => {
	test("private, loopback, link-local and reserved addresses are not public", () => {
		for (const address of [
			"127.0.0.1",
			"10.1.2.3",
			"172.16.0.1",
			"192.168.1.1",
			"169.254.169.254",
			"100.64.0.1",
			"::1",
			"fe80::1",
			"fc00::1",
			"::ffff:127.0.0.1",
			"2002:7f00:1::",
		]) {
			expect(isPublicAddress(address)).toBe(false);
		}
		for (const address of ["93.184.216.34", "2606:4700:4700::1111"]) {
			expect(isPublicAddress(address)).toBe(true);
		}
	});
});
