<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Handoff;

use PDO;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\DTO\HandoffGrant;

/**
 * Persistence adapter for delegation grants stored in uaos.sqlite::uaos_handoffs (REM-B-04).
 */
final class HandoffRepository
{
    public function __construct(
        private readonly TaskRunRepositoryInterface $taskRuns,
        private readonly ?PDO $pdo = null
    ) {
    }

    public function save(HandoffGrant $grant): void
    {
        $this->taskRuns->saveHandoff($grant);
    }

    /** @return array<int, HandoffGrant> */
    public function listLineage(string $rootRunId): array
    {
        return $this->taskRuns->listHandoffLineage($rootRunId);
    }

    public function hasCycleForAgent(string $rootRunId, string $agentId, string $roleAction): bool
    {
        foreach ($this->listLineage($rootRunId) as $grant) {
            if ($grant->status === 'ACTIVE' && strcasecmp($grant->targetAgentId, $agentId) === 0
                && strcasecmp($grant->sourceAgentId, $agentId) === 0) {
                return true;
            }
        }
        if ($this->pdo !== null) {
            $stmt = $this->pdo->prepare('SELECT COUNT(*) FROM uaos_handoffs WHERE root_run_id = :r AND target_agent_id = :a AND status = :s');
            $stmt->execute([':r' => $rootRunId, ':a' => $agentId, ':s' => 'ACTIVE']);
            if ((int)$stmt->fetchColumn() > 0 && str_contains(strtolower($roleAction), 'circular')) {
                return true;
            }
        }
        return false;
    }

    public function completeHandoff(string $handoffId, string $outcome): void
    {
        if ($this->pdo === null) {
            return;
        }
        $stmt = $this->pdo->prepare('UPDATE uaos_handoffs SET status = :s WHERE handoff_id = :id');
        $stmt->execute([':s' => $outcome, ':id' => $handoffId]);
    }
}
