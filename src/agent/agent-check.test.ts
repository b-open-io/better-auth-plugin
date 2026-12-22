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

import {
	afterAll,
	afterEach,
	beforeAll,
	describe,
	expect,
	test,
} from "bun:test";
import { EventEmitter } from "node:events";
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
	type AgentSpend,
	createAgentCheck,
	presentAgentPermission,
	serviceIdentityKey,
} from "./index.js";
import {
	createPublicFetch,
	isPublicAddress,
	type PublicFetchDeps,
} from "./public-fetch.js";
import { releaseOnce } from "./service.js";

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

/** The delegation body the agent sends to the service, for calls to verify directly. */
async function delegationFor(
	given: Awaited<ReturnType<typeof permission>>,
	verifier: string = pub(service),
) {
	const keyring = await MasterCertificate.createKeyringForVerifier(
		wallet(agent),
		pub(owner),
		verifier,
		given.permission.fields,
		Object.keys(given.permission.fields),
		given.subjectKeyring,
		given.permission.serialNumber,
	);
	return { ...given.permission, keyring };
}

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
	// Sigma's status answer for an active permission, as piece 1 serves it.
	sigmaAnswers.set(master.serialNumber, {
		certifier: master.certifier,
		checkedAt: new Date().toISOString(),
		expiry: new Date(fields.expiry ?? 0).toISOString(),
		revocationOutpoint: revocation,
		serialNumber: master.serialNumber,
		subject: master.subject,
		valid: true,
		...options.sigma,
	});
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

/** A test's own answer for one request, ahead of the defaults below. */
let override: ((url: URL) => Response | undefined) | undefined;
/** What the check sent to Sigma, as Sigma saw it. */
const sigmaRequests: {
	method: string;
	serialNumber: string | null;
	cache: string | undefined;
}[] = [];

function resolveBody(): Record<string, unknown> {
	return {
		certificate: handle,
		domain: DOMAIN,
		handle: HANDLE,
		identityKey: pub(owner),
		messagebox: `https://${DOMAIN}/messagebox`,
		metanetHandles: "1.0",
		revoked: false,
		ttl: 60,
	};
}

/** The network beyond the service, as the check's `fetch`. */
const network = (async (input: string | URL | Request, init?: RequestInit) => {
	const url = new URL(String(input));
	requests.push(`${init?.method ?? "GET"} ${url.href}`);
	const answer = override?.(url);
	if (answer) return answer;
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
		return Response.json(resolveBody());
	}
	if (
		`${url.origin}${url.pathname}` === `${SIGMA}/api/brc169/delegations/status`
	) {
		const serialNumber = url.searchParams.get("serialNumber");
		sigmaRequests.push({
			cache: init?.cache,
			method: init?.method ?? "GET",
			serialNumber,
		});
		const answer = sigmaAnswers.get(serialNumber ?? "");
		return answer
			? Response.json(answer, { headers: { "cache-control": "no-store" } })
			: Response.json({ error: "server_error" }, { status: 500 });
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

/**
 * The service's running totals, as a database would keep them: each reserve
 * waits a moment, as a query does, then reads and writes in one step, which
 * is what `UPDATE ... WHERE spent + $amt <= totalCap` gives.
 */
const ledger = new Map<string, number>();
const reserveCalls: AgentSpend[] = [];
const ledgerKey = (spend: AgentSpend) =>
	`${spend.principalIdentityKey}/${spend.serialNumber}`;
async function reserve(spend: AgentSpend): Promise<boolean> {
	reserveCalls.push(spend);
	await new Promise((resolve) => setTimeout(resolve, 5));
	const key = ledgerKey(spend);
	const held = ledger.get(key) ?? 0;
	if (held + spend.satoshis > spend.totalCap) return false;
	ledger.set(key, held + spend.satoshis);
	return true;
}
async function release(spend: AgentSpend): Promise<void> {
	const key = ledgerKey(spend);
	ledger.set(key, (ledger.get(key) ?? 0) - spend.satoshis);
}

const check = createAgentCheck({
	fetch: network,
	release,
	reserve,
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
			actionFails?: boolean;
			delegation?: unknown;
		};
		lastVerdict = await check.verify({
			delegation: body.delegation,
			identityKey: req.auth?.identityKey ?? "",
			scope: body.scope,
			...(body.satoshis === undefined ? {} : { satoshis: body.satoshis }),
		});
		if (lastVerdict.ok && body.actionFails) {
			await lastVerdict.release?.();
			res.status(502).json({ error: "ACTION_FAILED" });
		} else if (lastVerdict.ok) {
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

afterEach(() => {
	override = undefined;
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

	test("a total cap is held through reserve, per permission", async () => {
		const given = await permission(
			{ perActionCap: "3000", totalCap: "5000" },
			{},
		);
		const key = `${pub(owner)}/${given.permission.serialNumber}`;
		expect(
			(await present(given, { satoshis: 3000, scope: "mint" })).status,
		).toBe(200);
		expect(lastVerdict).toMatchObject({ perActionCap: 3000, totalCap: 5000 });
		expect(ledger.get(key)).toBe(3000);
		expect(reserveCalls.at(-1)).toEqual({
			principalIdentityKey: pub(owner),
			satoshis: 3000,
			serialNumber: given.permission.serialNumber,
			totalCap: 5000,
		});
		// Within the per-action cap, but past the total.
		expect(
			(await present(given, { satoshis: 2001, scope: "mint" })).body,
		).toEqual({ error: "CAP_EXCEEDED" });
		expect(ledger.get(key)).toBe(3000);
		expect(
			(await present(given, { satoshis: 2000, scope: "mint" })).status,
		).toBe(200);
		expect(ledger.get(key)).toBe(5000);
		// Over the per-action cap is refused before anything is reserved.
		const calls = reserveCalls.length;
		expect(
			(await present(given, { satoshis: 3001, scope: "mint" })).body,
		).toEqual({ error: "CAP_EXCEEDED" });
		expect(reserveCalls.length).toBe(calls);
	});

	test("two spends at once, where only one fits: exactly one passes", async () => {
		const given = await permission(
			{ perActionCap: "3000", totalCap: "5000" },
			{},
		);
		const answers = await Promise.all([
			present(given, { satoshis: 3000, scope: "mint" }),
			present(given, { satoshis: 3000, scope: "mint" }),
		]);
		expect(answers.map((answer) => answer.status).sort()).toEqual([200, 403]);
		expect(answers.find((answer) => answer.status === 403)?.body).toEqual({
			error: "CAP_EXCEEDED",
		});
		expect(ledger.get(`${pub(owner)}/${given.permission.serialNumber}`)).toBe(
			3000,
		);
	});

	test("a failed action gives its reservation back, once", async () => {
		const given = await permission(
			{ perActionCap: "3000", totalCap: "3000" },
			{},
		);
		const key = `${pub(owner)}/${given.permission.serialNumber}`;
		expect(
			(
				await present(given, {
					actionFails: true,
					satoshis: 3000,
					scope: "mint",
				})
			).status,
		).toBe(502);
		expect(ledger.get(key)).toBe(0);
		const verdict = lastVerdict;
		if (!verdict?.ok || !verdict.release) throw new Error("no release");
		await verdict.release();
		expect(ledger.get(key)).toBe(0);
		expect(
			(await present(given, { satoshis: 3000, scope: "mint" })).status,
		).toBe(200);
		expect(ledger.get(key)).toBe(3000);
	});

	test("reserve runs only after every other check passes", async () => {
		const given = await permission(
			{ perActionCap: "3000", totalCap: "5000" },
			{},
		);
		sigmaAnswers.set(given.permission.serialNumber, {
			checkedAt: new Date().toISOString(),
			code: "REVOKED",
			message: "the owner switched this permission off",
			serialNumber: given.permission.serialNumber,
			valid: false,
		});
		const calls = reserveCalls.length;
		expect(
			(await present(given, { satoshis: 1000, scope: "mint" })).body,
		).toEqual({ error: "REVOKED" });
		expect(
			(await present(given, { satoshis: 1000, scope: "burn" })).body,
		).toEqual({ error: "ACTION_OUT_OF_SCOPE" });
		expect(reserveCalls.length).toBe(calls);
		// No reservation without a spend, and none without a total cap.
		const uncapped = await permission();
		expect(
			(await present(uncapped, { satoshis: 1000, scope: "mint" })).status,
		).toBe(200);
		expect(lastVerdict).not.toHaveProperty("release");
		expect(reserveCalls.length).toBe(calls);
	});

	test("a reserve that fails or is missing refuses the spend", async () => {
		const given = await permission(
			{ perActionCap: "3000", totalCap: "5000" },
			{},
		);
		const broken = createAgentCheck({
			fetch: network,
			release,
			reserve: async () => {
				throw new Error("database down");
			},
			serviceKey: service.toHex(),
			sigmaUrl: SIGMA,
		});
		const request = {
			delegation: await delegationFor(given),
			identityKey: pub(agent),
			satoshis: 1000,
			scope: "mint",
		};
		expect(await broken.verify(request)).toMatchObject({
			code: "CAP_EXCEEDED",
			ok: false,
		});
		const untracked = createAgentCheck({
			fetch: network,
			serviceKey: service.toHex(),
			sigmaUrl: SIGMA,
		});
		expect(await untracked.verify(request)).toMatchObject({
			code: "INVALID_REQUEST",
			ok: false,
		});
		// Without a spend, a check that keeps no totals still passes.
		expect(
			await untracked.verify({ ...request, satoshis: undefined }),
		).toMatchObject({ ok: true });
	});

	test("a total cap alone also caps one action", async () => {
		const given = await permission(
			{ totalCap: "2000" },
			{ omit: ["perActionCap"] },
		);
		expect(
			(await present(given, { satoshis: 2001, scope: "mint" })).body,
		).toEqual({ error: "CAP_EXCEEDED" });
		expect(
			(await present(given, { satoshis: 2000, scope: "mint" })).status,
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

	test("Sigma's off codes map to the documented refusals", async () => {
		for (const [code, refusal] of [
			["REVOKED", "REVOKED"],
			["AGENT_REMOVED", "REVOKED"],
			["EXPIRED", "EXPIRED"],
			["NOT_ACTIVE", "REVOCATION_UNKNOWN"],
			["UNKNOWN_DELEGATION", "REVOCATION_UNKNOWN"],
			["SOMETHING_NEW", "REVOCATION_UNKNOWN"],
		]) {
			const given = await permission(
				{},
				{ sigma: { code, message: "off", valid: false } },
			);
			expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
				error: refusal,
			});
		}
	}, 30_000);

	test("a Sigma answer outside the documented shape refuses", async () => {
		for (const change of [
			{ valid: "true" },
			{ serialNumber: "A".repeat(43) + "=" },
			{ checkedAt: "2026-12-22 12:00:00" },
			{ checkedAt: "2026-02-30T12:00:00Z" },
			{ checkedAt: undefined },
			{ expiry: new Date(Date.now() - 1000).toISOString() },
			{ certifier: pub(PrivateKey.fromRandom()) },
			{ subject: pub(PrivateKey.fromRandom()) },
		]) {
			const given = await permission({}, { sigma: change });
			expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
				error: "REVOCATION_UNKNOWN",
			});
		}
		const given = await permission();
		override = (url) =>
			url.pathname === "/api/brc169/delegations/status"
				? new Response(
						JSON.stringify(sigmaAnswers.get(given.permission.serialNumber)),
						{
							headers: { "content-type": "text/plain" },
						},
					)
				: undefined;
		expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
			error: "REVOCATION_UNKNOWN",
		});
	}, 30_000);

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

	test("Sigma is asked once, by GET with the serial number, uncached", async () => {
		const given = await permission();
		sigmaRequests.length = 0;
		expect((await present(given, { scope: "drafts:edit" })).status).toBe(200);
		expect(sigmaRequests).toEqual([
			{
				cache: "no-store",
				method: "GET",
				serialNumber: given.permission.serialNumber,
			},
		]);
	});

	test("a WhatsOnChain answer that does not list the output refuses", async () => {
		for (const vout of [[null], [{ n: 7 }], [], "0"]) {
			const given = await permission();
			const [txid] = given.permission.revocationOutpoint.split(".");
			override = (url) =>
				url.pathname.endsWith(`/tx/hash/${txid}`)
					? Response.json({ txid, vout })
					: undefined;
			expect(
				await check.verify({
					delegation: await delegationFor(given),
					identityKey: pub(agent),
					scope: "drafts:edit",
				}),
			).toMatchObject({ code: "REVOCATION_UNKNOWN", ok: false });
		}
	}, 30_000);

	test("a scope that is not a string is refused, even under *", async () => {
		const given = await permission({ scope: "*" });
		const delegation = await delegationFor(given);
		for (const scope of [null, ["mint"], 7, "*", "Mint", "mint:"]) {
			expect(
				await check.verify({
					delegation,
					identityKey: pub(agent),
					scope: scope as string,
				}),
			).toMatchObject({ code: "INVALID_REQUEST", ok: false });
		}
	});

	test("a malformed revocation outpoint object is refused", async () => {
		const given = await permission();
		const delegation = await delegationFor(given);
		const [txid] = given.permission.revocationOutpoint.split(".");
		for (const revocationOutpoint of [
			{ txid: [txid], vout: 0 },
			{ txid, vout: "0" },
			{ txid, vout: -1 },
			{ txid, vout: 0.5 },
		]) {
			expect(
				await check.verify({
					delegation: { ...delegation, revocationOutpoint },
					identityKey: pub(agent),
					scope: "drafts:edit",
				}),
			).toMatchObject({ code: "INVALID_PRESENTATION", ok: false });
		}
	});

	test("a mixed-case owner handle is read lowercased", async () => {
		const given = await permission({ delegator: "@Owner@Owner-Host.Example" });
		expect((await present(given, { scope: "drafts:edit" })).status).toBe(200);
		expect(lastVerdict).toMatchObject({ delegator: DELEGATOR, ok: true });
	});

	test("a resolution answer outside BRC-169 section 5.2 refuses", async () => {
		const resolvePath = "/.well-known/metanet-handles/resolve";
		for (const change of [
			{ metanetHandles: "2.0" },
			{ metanetHandles: "1" },
			{ metanetHandles: "10.0" },
			{ messagebox: undefined },
			{ messagebox: "http://owner-host.example/messagebox" },
			{ ttl: -1 },
			{ ttl: "60" },
			{ revoked: true },
		]) {
			const given = await permission();
			override = (url) =>
				url.pathname === resolvePath
					? Response.json({ ...resolveBody(), ...change })
					: undefined;
			expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
				error: "ROOT_DELEGATOR_UNRESOLVED",
			});
		}
		const given = await permission();
		override = (url) =>
			url.pathname === "/manifest.json"
				? Response.json({
						metanet: {
							handles: { version: "11.0" },
							trust: { publicKey: pub(host) },
						},
					})
				: undefined;
		expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
			error: "ROOT_DELEGATOR_UNRESOLVED",
		});
	}, 30_000);

	test("a revoked or badly signed handle certificate refuses", async () => {
		const given = await permission();
		spent.add(handle.revocationOutpoint);
		try {
			expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
				error: "ROOT_DELEGATOR_UNRESOLVED",
			});
		} finally {
			spent.delete(handle.revocationOutpoint);
		}
		const other = await handleCertificate();
		override = (url) =>
			url.pathname === "/.well-known/metanet-handles/resolve"
				? Response.json({
						...resolveBody(),
						certificate: { ...handle, signature: other.signature },
					})
				: undefined;
		expect((await present(given, { scope: "drafts:edit" })).body).toEqual({
			error: "ROOT_DELEGATOR_UNRESOLVED",
		});
	});

	test("a bad owner signature or an incomplete keyring is refused", async () => {
		const given = await permission();
		const delegation = await delegationFor(given);
		const forged = await delegationFor(await permission());
		expect(
			await check.verify({
				delegation: { ...delegation, signature: forged.signature },
				identityKey: pub(agent),
				scope: "drafts:edit",
			}),
		).toMatchObject({ code: "BAD_SIGNATURE", ok: false });
		const { scope: _dropped, ...partial } = delegation.keyring;
		expect(
			await check.verify({
				delegation: { ...delegation, keyring: partial },
				identityKey: pub(agent),
				scope: "drafts:edit",
			}),
		).toMatchObject({ code: "FIELDS_UNREVEALED", ok: false });
	});

	test("a grant mixing * with scope tokens is refused", async () => {
		const given = await permission({ scope: "*,mint" });
		expect(
			await check.verify({
				delegation: await delegationFor(given),
				identityKey: pub(agent),
				scope: "mint",
			}),
		).toMatchObject({ code: "INVALID_FIELDS", ok: false });
	});

	test("a request that fails locally makes no outbound request", async () => {
		const given = await permission({ scope: "drafts:edit" });
		const before = requests.length;
		expect((await present(given, { satoshis: 1, scope: "mint" })).body).toEqual(
			{ error: "ACTION_OUT_OF_SCOPE" },
		);
		expect(requests.length).toBe(before);
	});
});

describe("release", () => {
	test("a release that throws at once is still called only once", async () => {
		let calls = 0;
		const give = releaseOnce(
			() => {
				calls += 1;
				throw new Error("store down");
			},
			{
				principalIdentityKey: "02".padEnd(66, "0"),
				satoshis: 1,
				serialNumber: "s",
				totalCap: 1,
			},
		);
		await expect(give()).rejects.toThrow("store down");
		await expect(give()).rejects.toThrow("store down");
		expect(calls).toBe(1);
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
		for (const serviceKey of [
			"0".repeat(64),
			"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
			"f".repeat(64),
		]) {
			expect(() => createAgentCheck({ serviceKey, sigmaUrl: SIGMA })).toThrow(
				"not a valid secp256k1 private key",
			);
		}
	});

	test("reserve and release come together", () => {
		expect(() =>
			createAgentCheck({
				reserve,
				serviceKey: service.toHex(),
				sigmaUrl: SIGMA,
			}),
		).toThrow("reserve and release");
	});

	test("an agent key outside the curve is refused before anything is sent", async () => {
		const given = await permission();
		await expect(
			presentAgentPermission({
				agentKey: "0".repeat(64),
				body: {},
				permission: given.permission,
				subjectKeyring: given.subjectKeyring,
				url: `${base}/api/act`,
			}),
		).rejects.toThrow("agentKey");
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

describe("the public fetch answers", () => {
	test("204, 205 and 304 come back without a body, and never crash", async () => {
		for (const status of [204, 205, 304, 200]) {
			const deps: PublicFetchDeps = {
				request: (() => {
					const outgoing = new EventEmitter() as EventEmitter & {
						end: () => void;
					};
					outgoing.end = () => {
						const incoming = new EventEmitter() as EventEmitter & {
							statusCode: number;
							headers: Record<string, string>;
						};
						incoming.statusCode = status;
						incoming.headers = { "content-type": "application/json" };
						outgoing.emit("response", incoming);
						incoming.emit("data", Buffer.from("{}"));
						incoming.emit("end");
					};
					return outgoing;
				}) as unknown as PublicFetchDeps["request"],
				resolve: () =>
					Promise.resolve([{ address: "93.184.216.34", family: 4 }]),
				timeoutMs: 1000,
			};
			const response = await createPublicFetch(deps)(
				"https://answers.example.com/x",
			);
			expect(response.status).toBe(status);
			expect(response.headers.get("content-type")).toBe("application/json");
			expect(await response.text()).toBe(status === 200 ? "{}" : "");
		}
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
