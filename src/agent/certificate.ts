/**
 * The BRC-52 and BRC-169 wire shapes the agent check reads: the owner's
 * delegation certificate (BRC-169 section 9) and the handle certificate a
 * handle host answers with (section 4.1). Parsing only; nothing here touches
 * the network or a key.
 */

import {
	type Base64String,
	Certificate,
	PrivateKey,
	ProtoWallet,
	type PubKeyHex,
	PublicKey,
	Signature,
	Utils,
	VerifiableCertificate,
} from "@bsv/sdk";

/** BRC-169 section 4.5: `metanet-handles delegation certificate v1`. */
export const DELEGATION_CERTIFICATE_TYPE =
	"30kchAJIGfLxzCNloCJNLI3AtkgA8UbkxlXU2Cj4PpA=";
/** BRC-169 section 4.5: `metanet-handles handle certificate v1`. */
export const HANDLE_CERTIFICATE_TYPE =
	"XgCFdUfxEcI+3xtDjsIuSAjMl5EwzCUjsQc45ds1lC8=";

/** A BRC-52 certificate as JSON, with an optional verifier keyring. */
export interface CertificateWire {
	type: string;
	serialNumber: string;
	subject: string;
	certifier: string;
	revocationOutpoint: string;
	fields: Record<string, string>;
	signature: string;
	keyring?: Record<string, string>;
}

/** The delegation terms, once the keyring has opened them (section 9.1). */
export interface DelegationTerms {
	delegator: string;
	scope: "*" | string[];
	expiry: Date;
	perActionCap?: number;
	totalCap?: number;
	expiryHeight?: number;
	delegable: boolean;
	maxDepth: number;
}

export class WireError extends Error {}

const COMPRESSED_KEY = /^0[23][0-9a-f]{64}$/;
const OUTPOINT = /^([0-9a-f]{64})\.(0|[1-9]\d*)$/;
const CANONICAL_BASE64 =
	/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const DER_HEX = /^30[0-9a-f]+$/;
const UTC_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
const UNSIGNED_INTEGER = /^(?:0|[1-9]\d*)$/;
const SCOPE_TOKEN = /^[a-z0-9-]{1,32}(?::[a-z0-9_.-]{1,64})?$/;
const HANDLE = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/;
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_LITERAL = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const LETTER = /[a-z]/;

const DELEGATION_FIELDS = ["delegator", "expiry", "scope"];
const DELEGATION_OPTIONAL_FIELDS = [
	"delegable",
	"expiryHeight",
	"maxDepth",
	"perActionCap",
	"totalCap",
];

export function isCompressedPublicKey(value: unknown): value is string {
	if (typeof value !== "string" || !COMPRESSED_KEY.test(value)) return false;
	try {
		return PublicKey.fromString(value).toString() === value;
	} catch {
		return false;
	}
}

function plainObject(value: unknown, what: string): Record<string, unknown> {
	if (
		typeof value !== "object" ||
		value === null ||
		Array.isArray(value) ||
		(Object.getPrototypeOf(value) !== Object.prototype &&
			Object.getPrototypeOf(value) !== null)
	) {
		throw new WireError(`${what} must be a JSON object`);
	}
	return value as Record<string, unknown>;
}

function exactKeys(
	object: Record<string, unknown>,
	required: readonly string[],
	optional: readonly string[],
	what: string,
): void {
	const allowed = new Set([...required, ...optional]);
	if (
		required.some((key) => !Object.hasOwn(object, key)) ||
		Object.keys(object).some((key) => !allowed.has(key))
	) {
		throw new WireError(`${what} has missing or unexpected members`);
	}
}

function text(value: unknown, what: string): string {
	if (typeof value !== "string" || value.length === 0) {
		throw new WireError(`${what} must be a non-empty string`);
	}
	return value;
}

function base64(value: unknown, what: string, bytes?: number): string {
	const string = text(value, what);
	if (!CANONICAL_BASE64.test(string)) {
		throw new WireError(`${what} must be canonical Base64`);
	}
	const decoded = Utils.toArray(string, "base64");
	if (
		decoded.length === 0 ||
		Utils.toBase64(decoded) !== string ||
		(bytes !== undefined && decoded.length !== bytes)
	) {
		throw new WireError(`${what} must be canonical Base64`);
	}
	return string;
}

function stringMap(value: unknown, what: string): Record<string, string> {
	const object = plainObject(value, what);
	const result: Record<string, string> = {};
	for (const [name, entry] of Object.entries(object)) {
		if (
			name.length === 0 ||
			new TextEncoder().encode(name).length > 50 ||
			typeof entry !== "string"
		) {
			throw new WireError(`${what} must map field names to strings`);
		}
		result[name] = base64(entry, `${what}.${name}`);
	}
	return result;
}

function outpoint(value: unknown): string {
	let string = value;
	if (typeof value === "object" && value !== null) {
		const { txid, vout } = value as { txid?: unknown; vout?: unknown };
		if (
			typeof txid !== "string" ||
			typeof vout !== "number" ||
			!Number.isSafeInteger(vout) ||
			vout < 0
		) {
			throw new WireError("revocationOutpoint must be txid.vout");
		}
		string = `${txid}.${vout}`;
	}
	const match = typeof string === "string" ? OUTPOINT.exec(string) : null;
	if (!match || Number(match[2]) > 0xff_ff_ff_ff) {
		throw new WireError("revocationOutpoint must be txid.vout");
	}
	return string as string;
}

function derSignature(value: unknown): string {
	const string = text(value, "signature");
	try {
		if (
			DER_HEX.test(string) &&
			string.length % 2 === 0 &&
			Signature.fromDER(string, "hex").toDER("hex") === string
		) {
			return string;
		}
	} catch {
		// Falls through to the refusal below.
	}
	throw new WireError("signature must be a canonical DER signature in hex");
}

/** A well-formed BRC-52 certificate of `type` whose field names are `names`. */
export function parseCertificate(
	value: unknown,
	type: string,
	names: { required: readonly string[]; optional: readonly string[] },
): CertificateWire {
	const object = plainObject(value, "certificate");
	exactKeys(
		object,
		[
			"type",
			"serialNumber",
			"subject",
			"certifier",
			"revocationOutpoint",
			"fields",
			"signature",
		],
		["keyring"],
		"certificate",
	);
	if (object.type !== type) {
		throw new WireError("certificate is not of the expected type");
	}
	const subject = text(object.subject, "subject");
	const certifier = text(object.certifier, "certifier");
	if (!(isCompressedPublicKey(subject) && isCompressedPublicKey(certifier))) {
		throw new WireError("subject and certifier must be compressed public keys");
	}
	const fields = stringMap(object.fields, "fields");
	exactKeys(fields, names.required, names.optional, "fields");
	const certificate: CertificateWire = {
		certifier,
		fields,
		revocationOutpoint: outpoint(object.revocationOutpoint),
		serialNumber: base64(object.serialNumber, "serialNumber", 32),
		signature: derSignature(object.signature),
		subject,
		type,
	};
	if (object.keyring !== undefined) {
		const keyring = stringMap(object.keyring, "keyring");
		if (Object.keys(keyring).some((name) => !Object.hasOwn(fields, name))) {
			throw new WireError("keyring may reveal only certificate fields");
		}
		certificate.keyring = keyring;
	}
	return certificate;
}

export function parseDelegationCertificate(value: unknown): CertificateWire {
	return parseCertificate(value, DELEGATION_CERTIFICATE_TYPE, {
		optional: DELEGATION_OPTIONAL_FIELDS,
		required: DELEGATION_FIELDS,
	});
}

export function parseHandleCertificate(value: unknown): CertificateWire {
	return parseCertificate(value, HANDLE_CERTIFICATE_TYPE, {
		optional: [],
		required: ["domain", "handle"],
	});
}

function sdkCertificate(certificate: CertificateWire): Certificate {
	return Certificate.fromObject({
		certifier: certificate.certifier as PubKeyHex,
		fields: certificate.fields,
		revocationOutpoint: certificate.revocationOutpoint,
		serialNumber: certificate.serialNumber as Base64String,
		signature: certificate.signature,
		subject: certificate.subject as PubKeyHex,
		type: certificate.type as Base64String,
	});
}

/** The certifier's BRC-52 signature over the encrypted fields. */
export async function signatureHolds(
	certificate: CertificateWire,
): Promise<boolean> {
	try {
		return await sdkCertificate(certificate).verify();
	} catch {
		return false;
	}
}

/**
 * Open the fields with `keyring` for `wallet`'s key. Null when the keyring
 * does not open every field: a withheld field must never read as "no limit".
 */
export async function openFields(
	certificate: CertificateWire,
	keyring: Record<string, string>,
	wallet: ProtoWallet,
): Promise<Record<string, string> | null> {
	const names = Object.keys(certificate.fields).sort().join(",");
	if (Object.keys(keyring).sort().join(",") !== names) return null;
	try {
		const sdk = sdkCertificate(certificate);
		const fields = await new VerifiableCertificate(
			sdk.type,
			sdk.serialNumber,
			sdk.subject,
			sdk.certifier,
			sdk.revocationOutpoint,
			sdk.fields,
			keyring,
			sdk.signature,
		).decryptFields(wallet);
		return Object.keys(fields).sort().join(",") === names ? fields : null;
	} catch {
		return null;
	}
}

/** A handle certificate's own `anyone` keyring, opened (section 4.1 check 3). */
export function openWithAnyone(
	certificate: CertificateWire,
): Promise<Record<string, string> | null> {
	return openFields(
		certificate,
		certificate.keyring ?? {},
		new ProtoWallet("anyone"),
	);
}

function assertDomain(value: string): void {
	const labels = value.split(".");
	if (
		value.length > 253 ||
		labels.length < 2 ||
		value !== value.toLowerCase() ||
		IPV4_LITERAL.test(value) ||
		!LETTER.test(labels.at(-1) ?? "") ||
		!labels.every((label) => DOMAIN_LABEL.test(label))
	) {
		throw new WireError("domain must be a normalized domain name");
	}
}

/** `@handle@domain` without a tag, lowercased: the only form that resolves. */
export function parseDomainHandle(value: string): {
	handle: string;
	domain: string;
} {
	const match = /^@([^@+]+)@([^@]+)$/.exec(value.toLowerCase());
	const handle = match?.[1];
	const domain = match?.[2];
	if (!(handle && domain && HANDLE.test(handle))) {
		throw new WireError("delegator must be @handle@domain");
	}
	assertDomain(domain);
	return { domain, handle };
}

function count(value: string | undefined, what: string, zero: boolean) {
	if (value === undefined) return undefined;
	if (!UNSIGNED_INTEGER.test(value) || (!zero && value === "0")) {
		throw new WireError(`${what} must be a whole number`);
	}
	const number = Number(value);
	if (!Number.isSafeInteger(number)) {
		throw new WireError(`${what} is too large`);
	}
	return number;
}

function utcInstant(value: string | undefined): Date {
	const date = new Date(value ?? "");
	if (
		!(value && UTC_INSTANT.test(value)) ||
		Number.isNaN(date.getTime()) ||
		date.toISOString().slice(0, 19) !== value.slice(0, 19)
	) {
		throw new WireError("expiry must be an ISO-8601 UTC time");
	}
	return date;
}

/** Section 9.1 and 9.2 grammar for the opened delegation fields. */
export function parseDelegationTerms(
	fields: Record<string, string>,
): DelegationTerms {
	const { handle, domain } = parseDomainHandle(fields.delegator ?? "");
	const delegator = `@${handle}@${domain}`;
	const scopeText = fields.scope ?? "";
	const scope = scopeText === "*" ? "*" : scopeText.split(",");
	if (scope !== "*" && !scope.every((token) => SCOPE_TOKEN.test(token))) {
		throw new WireError("scope does not follow the BRC-169 grammar");
	}
	if (
		fields.delegable !== undefined &&
		fields.delegable !== "true" &&
		fields.delegable !== "false"
	) {
		throw new WireError("delegable must be true or false");
	}
	const terms: DelegationTerms = {
		delegable: fields.delegable === "true",
		delegator,
		expiry: utcInstant(fields.expiry),
		maxDepth: count(fields.maxDepth, "maxDepth", false) ?? 1,
		scope,
	};
	const perActionCap = count(fields.perActionCap, "perActionCap", true);
	const totalCap = count(fields.totalCap, "totalCap", true);
	const expiryHeight = count(fields.expiryHeight, "expiryHeight", true);
	if (perActionCap !== undefined) terms.perActionCap = perActionCap;
	if (totalCap !== undefined) terms.totalCap = totalCap;
	if (expiryHeight !== undefined) terms.expiryHeight = expiryHeight;
	return terms;
}

const CURVE_ORDER = BigInt(
	"0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
);

/**
 * A secp256k1 private key from exactly 64 hex characters, refused unless
 * 0 < k < n: the SDK would quietly reduce a larger value to another key.
 */
export function privateKeyFromHex(value: unknown, what: string): PrivateKey {
	if (typeof value !== "string" || !/^[0-9a-fA-F]{64}$/.test(value)) {
		throw new TypeError(`${what} must be a private key in 64 hex characters`);
	}
	const k = BigInt(`0x${value}`);
	if (k === 0n || k >= CURVE_ORDER) {
		throw new TypeError(`${what} is not a valid secp256k1 private key`);
	}
	return PrivateKey.fromHex(value);
}
