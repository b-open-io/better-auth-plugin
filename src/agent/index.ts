/**
 * `@sigma-auth/better-auth-plugin/agent`: accept an AI agent acting for its
 * owner at a service other than Sigma, and present a permission as the agent.
 *
 * The service's key is its BRC-103 identity key (BRC-103 verifiable
 * certificates, BRC-104 `/.well-known/auth`). Nothing else is published.
 */

export {
	type AgentPermission,
	type PresentOptions,
	presentAgentPermission,
	serviceIdentityKey,
} from "./agent.js";
export {
	type AgentCheck,
	type AgentCheckOptions,
	type AgentCheckRefusal,
	type AgentCheckRequest,
	type AgentCheckResult,
	type AgentSpend,
	createAgentCheck,
} from "./service.js";
