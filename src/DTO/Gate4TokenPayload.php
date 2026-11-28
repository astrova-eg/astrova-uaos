<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Immutable 16-field UAOS Gate 4 v2 Ed25519 payload structure (Section 15.2).
 */
readonly class Gate4TokenPayload
{
    /**
     * @param array<string, mixed> $operationDetails
     */
    public function __construct(
        public string $schemaVersion,
        public string $alg,
        public string $keyId,
        public string $audience,
        public string $environmentFp,
        public string $policyVersion,
        public string $runId,
        public string $taskId,
        public string $agentId,
        public int $stage,
        public string $operation,
        public string $authorizerId,
        public int $issuedAtUtc,
        public int $expiresAtUtc,
        public string $nonce,
        public array $operationDetails
    ) {
    }

    /**
     * Hydrates a typed DTO from a canonicalized payload associative array.
     *
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string)$data['schema_version'],
            (string)$data['alg'],
            (string)$data['key_id'],
            (string)$data['audience'],
            (string)$data['environment_fp'],
            (string)$data['policy_version'],
            (string)$data['run_id'],
            (string)$data['task_id'],
            (string)$data['agent_id'],
            (int)$data['stage'],
            (string)$data['operation'],
            (string)$data['authorizer_id'],
            (int)$data['issued_at_utc'],
            (int)$data['expires_at_utc'],
            (string)$data['nonce'],
            is_array($data['operation_details']) ? $data['operation_details'] : []
        );
    }
}
