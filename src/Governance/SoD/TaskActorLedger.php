<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\SoD;

use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;

/**
 * Tracks per-task/run creator, producer, reviewer, auditor, and certifier participation.
 */
final class TaskActorLedger
{
    /** @var array<string, array<string, array<int, string>>> */
    private array $memory = [];

    public function __construct(
        private readonly ?TaskRunRepositoryInterface $repository = null
    ) {
    }

    public function record(string $taskId, string $runId, string $agentId, string $roleAction): void
    {
        $key = $this->flagKey($taskId, $runId);
        $current = $this->getParticipations($taskId, $runId);
        $list = $current[$roleAction] ?? [];
        if (!in_array($agentId, $list, true)) {
            $list[] = $agentId;
        }
        $current[$roleAction] = $list;
        $this->memory[$key] = $current;

        if ($this->repository !== null) {
            $this->repository->setSystemFlag($key, json_encode($current, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        }
    }

    /** @return array<string, array<int, string>> */
    public function getParticipations(string $taskId, string $runId): array
    {
        $key = $this->flagKey($taskId, $runId);
        if (isset($this->memory[$key])) {
            return $this->memory[$key];
        }
        if ($this->repository !== null) {
            $raw = $this->repository->getSystemFlag($key);
            if ($raw !== null) {
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    return $this->memory[$key] = $decoded;
                }
            }
        }
        return [];
    }

    private function flagKey(string $taskId, string $runId): string
    {
        return "sod_ledger:{$taskId}:{$runId}";
    }
}
