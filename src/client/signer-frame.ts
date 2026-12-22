/**
 * The `allow` attribute of the Sigma signer iframe, shared by every signer that
 * embeds it. A cross-origin frame gets no passkey or storage-access permission
 * unless the embedding page names the origin. No `sandbox` is ever set: it would
 * block the popups Sigma opens for approvals.
 */
export function signerFrameAllow(sigmaUrl: string): string {
	const origin = new URL(sigmaUrl).origin;
	return [
		`publickey-credentials-get ${origin}`,
		`publickey-credentials-create ${origin}`,
		`storage-access ${origin}`,
	].join("; ");
}
