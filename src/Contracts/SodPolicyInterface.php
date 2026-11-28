<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

/**
 * Runtime Separation of Duties policy preventing self-review, self-audit, and creator-certifier conflicts.
 */
interface SodPolicyInterface
{
    /**
     * Verifies whether a candidate agent may perform the target role action given prior task actors.
     *
     * @param array<string, array<int, string>|string> $priorActors
     * @throws \UniversalAgentOS\Exceptions\SodViolationException
     */
    public function assertAllowed(
        string $taskId,
        string $runId,
        string $candidateAgentId,
        string $targetRoleAction,
        array $priorActors = []
    ): void;

    /**
     * Records verified actor-role participation for downstream SoD enforcement.
     */
    public function recordParticipation(
        string $taskId,
        string $runId,
        string $agentId,
        string $roleAction
    ): void;

    /**
     * Returns recorded actor-role participations keyed by role action for the run.
     *
     * @return array<string, array<int, string>>
     */
    public function getRunParticipations(string $taskId, string $runId): array;
}
