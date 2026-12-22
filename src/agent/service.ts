/**
 * The part a service runs to accept an AI agent acting for its owner, with
 * nobody present.
 *
 * The agent holds its own secp256k1 key. Its authority is the BRC-169 section
 * 9 delegation certificate its owner's wallet signed in Sigma's Add agent. It
 * calls the service over BRC-103 mutual authentication (BRC-104 over HTTP)
 * with its own key and sends that certificate with a keyring for the
 * service's BRC-103 identity key. There is no bearer token: a copied
 * certificate is useless to anyone who cannot sign as its subject.
 *
 * `verify` decides, fail-closed, in this order:
 *
 *  1. the key BRC-103 proved for the request is the certificate's subject;
 *  2. the owner's BRC-52 signature holds;
 *  3. the keyring opens every field with the service's key;
 *  4. the permission has not expired (60 seconds of skew) and covers the
 *     scope the service asked for, within its cap when the action spends;
 *  5. only then the network, all at once: Sigma says the permission is on,
 *     the owner's `@handle@domain` resolves to the signer (section 5.7), and
 *     the certificate's revocation output is unspent (section 4.2).
 *
 * Nothing here caches, retries, or runs in the background.
 */

import { ProtoWallet } from "@bsv/sdk";
import {
	type CertificateWire,
	isCompressedPublicKey,
	openFields,
	openWithAnyone,
	parseDelegationCertificate,
	parseDelegationTerms,
	parseDomainHandle,
	parseHandleCertificate,
	privateKeyFromHex,
	signatureHolds,
	WireError,
} from "./certificate.js";
import { publicFetch } from "./public-fetch.js";

export type AgentCheckRefusal =
	| "INVALID_REQUEST"
	| "INVALID_PRESENTATION"
	| "SUBJECT_MISMATCH"
	| "BAD_SIGNATURE"
	| "FIELDS_UNREVEALED"
	| "INVALID_FIELDS"
	| "EXPIRED"
	| "EXPIRY_HEIGHT_UNVERIFIABLE"
	| "ACTION_OUT_OF_SCOPE"
	| "CAP_REQUIRED"
	| "CAP_EXCEEDED"
	| "REVOKED"
	| "REVOCATION_UNKNOWN"
	| "ROOT_DELEGATOR_UNRESOLVED"
	| "ROOT_CERTIFIER_MISMATCH";

export interface AgentCheckOptions {
	/** Sigma's origin, e.g. `https://auth.sigmaidentity.com`. */
	sigmaUrl: string;
	/**
	 * The service's own identity private key, 64 hex characters: the key its
	 * BRC-104 server signs with, and so the key agents reveal permissions to.
	 * Use a key kept for this, not the service's OAuth client key.
	 */
	serviceKey: string;
	/**
	 * Every outbound request. Leave it out in production: the default reaches
	 * public HTTPS addresses only, pinned, without redirects, 5 seconds and
	 * 64 KiB at most. Tests and a local Sigma pass their own.
	 */
	fetch?: typeof fetch;
	/**
	 * Holds `satoshis` against the permission's `totalCap` in one atomic step,
	 * such as `UPDATE spend SET spent = spent + $satoshis WHERE principal = $1
	 * AND serial = $2 AND spent + $satoshis <= $totalCap`, inserting the row at
	 * zero first. True when the amount fit and is now held; false when it did
	 * not, which refuses with CAP_EXCEEDED. Called only for an action that
	 * spends under a permission with a `totalCap`, and only once every other
	 * check has passed. Required before such an action can pass. It must
	 * settle: `verify` waits for it. A throw refuses with CAP_EXCEEDED and
	 * nothing is released, so a store that may have committed before failing
	 * must reconcile that row itself.
	 */
	reserve?: (spend: AgentSpend) => Promise<boolean>;
	/**
	 * Gives back what `reserve` held, for an action that then failed:
	 * `spent = spent - $satoshis` for the same row. Called through the
	 * verdict's `release()`, at most once per reservation. Required with `reserve`.
	 */
	release?: (spend: AgentSpend) => Promise<void>;
}

/** One action's spend under one permission, as `reserve` and `release` receive it. */
export interface AgentSpend {
	/** The owner's identity key. With `serialNumber`, the key to keep the running total under. */
	principalIdentityKey: string;
	serialNumber: string;
	satoshis: number;
	totalCap: number;
}

export interface AgentCheckRequest {
	/**
	 * The identity key BRC-103 proved for THIS request, from the service's
	 * BRC-104 layer (`req.auth.identityKey` with `@bsv/auth-express-middleware`).
	 * Never a value read from the body.
	 */
	identityKey: string;
	/** The body's `delegation`: the certificate plus a keyring for this service. */
	delegation: unknown;
	/** The one scope token the action needs, e.g. `drafts:edit` or `mint`. */
	scope: string;
	/**
	 * What the action spends, in satoshis. Give it for every action that moves
	 * value: the permission must then carry a cap (section 9.3) that covers it.
	 */
	satoshis?: number;
}

export type AgentCheckResult =
	| {
			ok: true;
			/** The agent's own key: the certificate subject. */
			agentIdentityKey: string;
			/** The owner's identity key: the certificate signer. Act only on their resources. */
			principalIdentityKey: string;
			/** The owner's handle, `@handle@domain`. */
			delegator: string;
			scope: string;
			serialNumber: string;
			expiry: Date;
			/** Most one action may spend (section 9.3.4: `totalCap` when unset). */
			perActionCap?: number;
			/** Most the permission may spend in all, held through `reserve`. */
			totalCap?: number;
			/**
			 * Present when `satoshis` were reserved against `totalCap`. Call it if
			 * the action then fails, so the amount counts against nothing.
			 */
			release?: () => Promise<void>;
	  }
	| { ok: false; code: AgentCheckRefusal; message: string };

export interface AgentCheck {
	/** The public key agents reveal permissions to: the service's BRC-103 identity key. */
	serviceIdentityKey: string;
	verify(request: AgentCheckRequest): Promise<AgentCheckResult>;
}

type Refusal = Extract<AgentCheckResult, { ok: false }>;

const SKEW_MS = 60_000;
const SCOPE_TOKEN = /^[a-z0-9-]{1,32}(?::[a-z0-9_.-]{1,64})?$/;
const TXID = /^[0-9a-f]{64}$/;
const NULL_TXID = "0".repeat(64);
const WHATSONCHAIN = "https://api.whatsonchain.com/v1/bsv/main";
/**
 * Sigma's `code` for a permission that is off, and the refusal it maps to
 * (Sigma `docs/AGENT_PROOF.md`, "Asking Sigma"). Any other code is no answer.
 */
const SIGMA_OFF: Record<string, Refusal> = {
	AGENT_REMOVED: refuse("REVOKED", "the owner removed this agent in Sigma"),
	EXPIRED: refuse("EXPIRED", "Sigma says the permission has expired"),
	NOT_ACTIVE: refuse(
		"REVOCATION_UNKNOWN",
		"Sigma says the agent has not accepted this permission",
	),
	REVOKED: refuse("REVOKED", "the owner switched this permission off in Sigma"),
	UNKNOWN_DELEGATION: refuse(
		"REVOCATION_UNKNOWN",
		"Sigma has no record of this permission",
	),
};
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;

function refuse(code: AgentCheckRefusal, message: string): Refusal {
	return { code, message, ok: false };
}

function checkedSigmaUrl(value: string): URL {
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		throw new TypeError("sigmaUrl must be an absolute URL");
	}
	if (
		!(url.protocol === "https:" || url.protocol === "http:") ||
		url.username ||
		url.password ||
		url.pathname !== "/" ||
		url.search ||
		url.hash
	) {
		throw new TypeError("sigmaUrl must be an origin such as https://host");
	}
	return url;
}

/** Section 9.2: a granted token covers the request when it is the same verb, unqualified or equally qualified. */
function covers(scope: "*" | string[], requested: string): boolean {
	if (scope === "*") return true;
	const [verb, qualifier] = requested.split(":");
	return scope.some((token) => {
		const [grantedVerb, grantedQualifier] = token.split(":");
		return (
			grantedVerb === verb &&
			(grantedQualifier === undefined || grantedQualifier === qualifier)
		);
	});
}

async function getJson(
	send: typeof fetch,
	url: URL,
	init?: RequestInit,
): Promise<{
	status: number;
	contentType: string;
	body: Record<string, unknown> | null;
}> {
	const response = await send(url.href, { ...init, redirect: "manual" });
	const body = (await response.json().catch(() => null)) as unknown;
	return {
		body:
			body && typeof body === "object" && !Array.isArray(body)
				? (body as Record<string, unknown>)
				: null,
		contentType: (response.headers.get("content-type") ?? "")
			.replace(/;.*$/s, "")
			.trim()
			.toLowerCase(),
		status: response.status,
	};
}

type SpendState = "spent" | "unspent" | "unknown";

/**
 * Section 4.2 from WhatsOnChain's spent index. `/tx/{txid}/{vout}/spent`
 * answers 404 both for an unspent output and for one that does not exist, so
 * 404 means unspent only once `/tx/hash/{txid}` lists that output. The null
 * outpoint cannot be checked. Anything else is `unknown`, which refuses.
 */
async function spendState(
	send: typeof fetch,
	outpoint: string,
): Promise<SpendState> {
	const [txid = "", voutText = ""] = outpoint.split(".");
	const vout = Number(voutText);
	if (!TXID.test(txid) || txid === NULL_TXID || !Number.isSafeInteger(vout)) {
		return "unknown";
	}
	try {
		const spent = await getJson(
			send,
			new URL(`${WHATSONCHAIN}/tx/${txid}/${vout}/spent`),
		);
		if (spent.status === 200) {
			const spender = spent.body?.txid;
			return typeof spender === "string" && TXID.test(spender)
				? "spent"
				: "unknown";
		}
		if (spent.status !== 404) return "unknown";
		const transaction = await getJson(
			send,
			new URL(`${WHATSONCHAIN}/tx/hash/${txid}`),
		);
		const outputs = transaction.body?.vout;
		const output: unknown = Array.isArray(outputs) ? outputs[vout] : undefined;
		return transaction.status === 200 &&
			transaction.body?.txid === txid &&
			typeof output === "object" &&
			output !== null &&
			(output as { n?: unknown }).n === vout
			? "unspent"
			: "unknown";
	} catch {
		return "unknown";
	}
}

/** Section 5.7.3: major version 1, in the `1.x` form the BRC writes. */
function isVersionOne(value: unknown): boolean {
	return typeof value === "string" && /^1\.\d+$/.test(value);
}

function isHttpsUrl(value: unknown): boolean {
	if (typeof value !== "string") return false;
	try {
		return new URL(value).protocol === "https:";
	} catch {
		return false;
	}
}

/**
 * Section 5.7 for `@handle@domain`, with the section 4.1 checks on the handle
 * certificate. The identity key the handle belongs to, or null. Which host
 * failed, and how, stays out of every refusal.
 */
async function resolveHandle(
	send: typeof fetch,
	delegator: string,
): Promise<string | null> {
	try {
		const { handle, domain } = parseDomainHandle(delegator);
		const manifest = await getJson(
			send,
			new URL(`https://${domain}/manifest.json`),
		);
		const metanet = manifest.body?.metanet as
			| {
					trust?: { publicKey?: unknown };
					handles?: { version?: unknown; resolve?: unknown };
			  }
			| undefined;
		const trustKey = metanet?.trust?.publicKey;
		const handles = metanet?.handles;
		if (
			manifest.status !== 200 ||
			!handles ||
			!isCompressedPublicKey(trustKey) ||
			!isVersionOne(handles.version)
		) {
			return null;
		}
		const declared =
			handles.resolve ??
			`https://${domain}/.well-known/metanet-handles/resolve`;
		if (typeof declared !== "string") return null;
		const resolve = new URL(declared);
		if (resolve.protocol !== "https:") return null;
		resolve.searchParams.set("handle", handle);
		const answer = await getJson(send, resolve);
		const binding = answer.body;
		if (
			answer.status !== 200 ||
			!isVersionOne(binding?.metanetHandles) ||
			!isHttpsUrl(binding?.messagebox) ||
			!(Number.isSafeInteger(binding?.ttl) && (binding?.ttl as number) >= 0) ||
			binding?.handle !== handle ||
			binding.domain !== domain ||
			binding.revoked !== false ||
			!isCompressedPublicKey(binding.identityKey)
		) {
			return null;
		}
		const certificate = parseHandleCertificate(binding.certificate);
		const opened = await openWithAnyone(certificate);
		if (
			certificate.subject !== binding.identityKey ||
			certificate.certifier !== trustKey ||
			!(await signatureHolds(certificate)) ||
			opened?.handle !== handle ||
			opened.domain !== domain ||
			(await spendState(send, certificate.revocationOutpoint)) !== "unspent"
		) {
			return null;
		}
		return binding.identityKey;
	} catch {
		return null;
	}
}

function isUtcInstant(value: unknown): value is string {
	if (typeof value !== "string" || !ISO_UTC.test(value)) return false;
	const time = Date.parse(value);
	// Date.parse rolls 2026-02-30 over to March: a real date reads back the same.
	return (
		Number.isFinite(time) &&
		new Date(time).toISOString().slice(0, 19) === value.slice(0, 19)
	);
}

/**
 * Sigma's answer for this permission, from
 * `GET {sigmaUrl}/api/brc169/delegations/status?serialNumber=...`: on, or why
 * not. Anything but a 200 JSON answer in the documented shape, about this
 * certificate, refuses with REVOCATION_UNKNOWN.
 */
async function sigmaVerdict(
	send: typeof fetch,
	sigma: URL,
	certificate: CertificateWire,
): Promise<Refusal | null> {
	const noAnswer = refuse(
		"REVOCATION_UNKNOWN",
		"Sigma did not answer for this permission",
	);
	const url = new URL("/api/brc169/delegations/status", sigma);
	url.searchParams.set("serialNumber", certificate.serialNumber);
	let answer: Awaited<ReturnType<typeof getJson>>;
	try {
		answer = await getJson(send, url, {
			cache: "no-store",
			headers: { accept: "application/json" },
		});
	} catch {
		return noAnswer;
	}
	const body = answer.body;
	if (
		answer.status !== 200 ||
		answer.contentType !== "application/json" ||
		!body ||
		body.serialNumber !== certificate.serialNumber ||
		!isUtcInstant(body.checkedAt)
	) {
		return noAnswer;
	}
	if (body.valid === false) {
		const code = typeof body.code === "string" ? body.code : "";
		return Object.hasOwn(SIGMA_OFF, code)
			? (SIGMA_OFF[code] as Refusal)
			: noAnswer;
	}
	if (
		body.valid !== true ||
		!isUtcInstant(body.expiry) ||
		Date.parse(body.expiry) <= Date.parse(body.checkedAt)
	) {
		return noAnswer;
	}
	if (
		body.certifier !== certificate.certifier ||
		body.subject !== certificate.subject ||
		body.revocationOutpoint !== certificate.revocationOutpoint
	) {
		return refuse(
			"REVOCATION_UNKNOWN",
			"Sigma's record is for a different permission",
		);
	}
	return null;
}

/** Everything that needs no network, in order. The certificate and its terms, or a refusal. */
async function checkLocally(
	request: AgentCheckRequest,
	wallet: ProtoWallet,
	now: Date,
) {
	if (!isCompressedPublicKey(request.identityKey)) {
		return refuse(
			"INVALID_REQUEST",
			"no BRC-103 identity key for this request",
		);
	}
	if (typeof request.scope !== "string" || !SCOPE_TOKEN.test(request.scope)) {
		return refuse(
			"INVALID_REQUEST",
			"the scope is not one BRC-169 scope token",
		);
	}
	const { satoshis } = request;
	if (
		satoshis !== undefined &&
		!(Number.isSafeInteger(satoshis) && satoshis >= 0)
	) {
		return refuse("INVALID_REQUEST", "satoshis must be a whole number");
	}
	let certificate: CertificateWire;
	try {
		certificate = parseDelegationCertificate(request.delegation);
	} catch {
		return refuse(
			"INVALID_PRESENTATION",
			"send the BRC-169 delegation certificate with a keyring for this service",
		);
	}
	if (!certificate.keyring) {
		return refuse(
			"INVALID_PRESENTATION",
			"send the BRC-169 delegation certificate with a keyring for this service",
		);
	}
	if (certificate.subject !== request.identityKey) {
		return refuse(
			"SUBJECT_MISMATCH",
			"the key that signed this request is not the certificate's subject",
		);
	}
	if (!(await signatureHolds(certificate))) {
		return refuse("BAD_SIGNATURE", "the owner's signature does not verify");
	}
	const fields = await openFields(certificate, certificate.keyring, wallet);
	if (!fields) {
		return refuse(
			"FIELDS_UNREVEALED",
			"the keyring does not open every field for this service",
		);
	}
	let terms: ReturnType<typeof parseDelegationTerms>;
	try {
		terms = parseDelegationTerms(fields);
	} catch (error) {
		return refuse(
			"INVALID_FIELDS",
			error instanceof WireError ? error.message : "the fields are not valid",
		);
	}
	if (terms.expiry.getTime() + SKEW_MS < now.getTime()) {
		return refuse("EXPIRED", "the permission has expired");
	}
	if (terms.expiryHeight !== undefined) {
		return refuse(
			"EXPIRY_HEIGHT_UNVERIFIABLE",
			"the permission ends at a block height, which this check cannot read",
		);
	}
	if (!covers(terms.scope, request.scope)) {
		return refuse(
			"ACTION_OUT_OF_SCOPE",
			`the owner's grant does not cover ${request.scope}`,
		);
	}
	// Section 9.3.4: a missing perActionCap defaults to totalCap.
	const perActionCap = terms.perActionCap ?? terms.totalCap;
	const { totalCap } = terms;
	if (satoshis !== undefined) {
		if (perActionCap === undefined) {
			return refuse(
				"CAP_REQUIRED",
				"the action spends and the permission sets no cap",
			);
		}
		if (satoshis > perActionCap) {
			return refuse(
				"CAP_EXCEEDED",
				`the action spends more than the cap of ${perActionCap}`,
			);
		}
		if (totalCap !== undefined && satoshis > totalCap) {
			return refuse(
				"CAP_EXCEEDED",
				`the action spends more than the total of ${totalCap}`,
			);
		}
	}
	return { certificate, perActionCap, terms, totalCap };
}

/** @internal Exported for tests; not part of the package surface. */
export function releaseOnce(
	release: (spend: AgentSpend) => Promise<void>,
	spend: AgentSpend,
): () => Promise<void> {
	let done: Promise<void> | undefined;
	return () => {
		// Settled through a promise so a release that throws at once is still
		// called only once.
		done ??= Promise.resolve().then(() => release({ ...spend }));
		return done;
	};
}

/**
 * Build the check once per service. Throws at once for a bad `sigmaUrl` or
 * `serviceKey`; never throws from `verify`.
 */
export function createAgentCheck(options: AgentCheckOptions): AgentCheck {
	const sigma = checkedSigmaUrl(options.sigmaUrl);
	const key = privateKeyFromHex(options.serviceKey, "serviceKey");
	const wallet = new ProtoWallet(key);
	const send = options.fetch ?? publicFetch;
	const { reserve, release } = options;
	if ((reserve === undefined) !== (release === undefined)) {
		throw new TypeError("give reserve and release together");
	}
	return {
		serviceIdentityKey: key.toPublicKey().toString(),
		async verify(given) {
			try {
				// Read once: the caller's object may change while the checks wait.
				const request: AgentCheckRequest = {
					delegation: given.delegation,
					identityKey: given.identityKey,
					scope: given.scope,
					satoshis: given.satoshis,
				};
				const local = await checkLocally(request, wallet, new Date());
				if ("ok" in local) return local;
				const { certificate, terms } = local;
				const [sigmaRefusal, owner, spend] = await Promise.all([
					sigmaVerdict(send, sigma, certificate),
					resolveHandle(send, terms.delegator),
					spendState(send, certificate.revocationOutpoint),
				]);
				if (sigmaRefusal) return sigmaRefusal;
				if (owner === null) {
					return refuse(
						"ROOT_DELEGATOR_UNRESOLVED",
						"the owner's handle did not resolve to a verified identity key",
					);
				}
				if (owner !== certificate.certifier) {
					return refuse(
						"ROOT_CERTIFIER_MISMATCH",
						"the owner's handle belongs to a different key than the signer",
					);
				}
				if (spend === "spent") {
					return refuse("REVOKED", "the permission's off switch is spent");
				}
				if (spend !== "unspent") {
					return refuse(
						"REVOCATION_UNKNOWN",
						"the permission's off switch could not be read",
					);
				}
				const { satoshis } = request;
				const { totalCap } = local;
				let held: AgentSpend | undefined;
				if (satoshis !== undefined && totalCap !== undefined) {
					if (!reserve) {
						return refuse(
							"INVALID_REQUEST",
							"the permission caps its total spend and this service keeps no total",
						);
					}
					held = {
						principalIdentityKey: certificate.certifier,
						satoshis,
						serialNumber: certificate.serialNumber,
						totalCap,
					};
					let fits = false;
					try {
						fits = (await reserve({ ...held })) === true;
					} catch {
						fits = false;
					}
					if (!fits) {
						return refuse(
							"CAP_EXCEEDED",
							`the action would take the permission past its total of ${totalCap}`,
						);
					}
				}
				return {
					agentIdentityKey: certificate.subject,
					delegator: terms.delegator,
					expiry: terms.expiry,
					ok: true,
					principalIdentityKey: certificate.certifier,
					scope: request.scope,
					serialNumber: certificate.serialNumber,
					...(local.perActionCap === undefined
						? {}
						: { perActionCap: local.perActionCap }),
					...(totalCap === undefined ? {} : { totalCap }),
					...(held && release ? { release: releaseOnce(release, held) } : {}),
				};
			} catch {
				return refuse("INVALID_REQUEST", "the check could not run");
			}
		},
	};
}
