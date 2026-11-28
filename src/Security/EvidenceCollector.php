<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use UniversalAgentOS\Audit\AuditEventHasher;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\EvidenceCollectorInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;

/**
 * Continuous append-only evidence collector forwarding events monotonically to AuditLogWriterInterface (REM-F-01).
 */
class EvidenceCollector implements EvidenceCollectorInterface
{
    private ?string $activeSessionId = null;
    private ?string $activeTaskId = null;
    private ?string $activeAgentId = null;
    private ?string $activeDeptId = null;
    private ?string $activeAdapterId = null;
    private int $sessionStartTimestamp = 0;
    /** @var array<string, array<int, array<string, mixed>>> */
    private array $eventsByTask = [];

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly AuditEventHasher $hasher = new AuditEventHasher(),
        private readonly ResearchEvidenceAdapter $reportAdapter = new ResearchEvidenceAdapter()
    ) {
    }

    public function startSession(string $taskId, string $agentId, string $departmentId, string $adapterId): string
    {
        $this->activeTaskId = $taskId;
        $this->activeAgentId = $agentId;
        $this->activeDeptId = $departmentId;
        $this->activeAdapterId = $adapterId;
        $this->sessionStartTimestamp = time();
        $this->activeSessionId = 'sess_' . date('Ymd_His') . '_' . bin2hex(random_bytes(4));
        $this->eventsByTask[$taskId] ??= [];

        $this->auditWriter->appendEvent($this->sanitizeRunId($taskId), 'SESSION_STARTED', [
            'session_id' => $this->activeSessionId,
            'task_id' => $taskId,
            'agent_id' => $agentId,
            'department_id' => $departmentId,
            'adapter_id' => $adapterId,
        ]);

        return $this->activeSessionId;
    }

    public function recordEvent(string $operation, string $targetResource, string $permissionDecision, array $details = []): void
    {
        $cleanTarget = $this->hasher->sanitizeString($targetResource);
        /** @var array<string, mixed> $cleanDetails */
        $cleanDetails = $this->hasher->sanitizeForAudit($details);
        $taskId = $this->activeTaskId ?? 'unscoped';

        $auditEvent = $this->auditWriter->appendEvent($this->sanitizeRunId($taskId), $operation, [
            'session_id' => $this->activeSessionId,
            'task_id' => $taskId,
            'target_resource' => $cleanTarget,
            'permission_decision' => $permissionDecision,
            'details' => $cleanDetails,
        ]);

        $this->eventsByTask[$taskId][] = [
            'seq' => $auditEvent->seq,
            'entry_hash' => $auditEvent->entryHash,
            'timestamp' => $auditEvent->timestampUtc,
            'operation' => $operation,
            'target_resource' => $cleanTarget,
            'permission_decision' => $permissionDecision,
            'details' => $cleanDetails,
        ];
    }

    /** @param array<string, mixed> $details */
    public function recordResearchEvent(string $operation, string $targetResource, string $permissionDecision, array $details = []): void
    {
        $this->recordEvent($operation, $targetResource, $permissionDecision, $details);
    }

    public function recordGate0Decision(Gate0ClearanceResult $clearance): void
    {
        $decision = $clearance->isCleared() ? 'PERMITTED' : 'REJECTED';
        $this->recordEvent('GATE_0_EVALUATED', "rdei://tasks/{$clearance->taskId}/gate0", $decision, $this->reportAdapter->formatGate0Details($clearance));
    }

    public function endSession(string $status, string $summary): array
    {
        $duration = time() - $this->sessionStartTimestamp;
        $taskId = $this->activeTaskId ?? 'TASK-' . date('Ymd-His');
        $cleanSummary = $this->hasher->sanitizeString($summary);
        $events = $this->eventsByTask[$taskId] ?? [];

        $this->auditWriter->appendEvent($this->sanitizeRunId($taskId), 'SESSION_ENDED', [
            'session_id' => $this->activeSessionId,
            'task_id' => $taskId,
            'status' => $status,
            'duration_seconds' => $duration,
            'events_count' => count($events),
            'summary' => $cleanSummary,
        ]);

        $reports = $this->reportAdapter->writeSessionReports(
            $this->pathResolver,
            $this->activeSessionId,
            $taskId,
            $this->activeAgentId,
            $this->activeDeptId,
            $this->activeAdapterId,
            $status,
            $cleanSummary,
            $duration,
            $events
        );
        $this->activeSessionId = null;
        return $reports;
    }

    public function getActiveSessionId(): ?string
    {
        return $this->activeSessionId;
    }

    /** @return array<int, array<string, mixed>> */
    public function getEvents(?string $taskId = null): array
    {
        return $this->eventsByTask[$taskId ?? ($this->activeTaskId ?? 'unscoped')] ?? [];
    }

    private function sanitizeRunId(string $taskId): string
    {
        $clean = (string)preg_replace('/[^A-Za-z0-9_.\-]/', '_', $taskId);
        return ($clean === '' || $clean === '.' || $clean === '..') ? 'unscoped' : substr($clean, 0, 96);
    }
}
