<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Handoff;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\HandoffCoordinatorInterface;
use UniversalAgentOS\Contracts\SodPolicyInterface;
use UniversalAgentOS\DTO\CapabilitySet;
use UniversalAgentOS\DTO\HandoffGrant;
use UniversalAgentOS\DTO\HandoffRequest;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Exceptions\SodViolationException;

/**
 * Coordinates inter-agent handoffs with hop limits, SoD enforcement, monotonic attenuation, and SQLite/audit continuity (REM-B-04).
 */
final class HandoffCoordinator implements HandoffCoordinatorInterface
{
    public function __construct(
        private readonly HandoffRepository $repository,
        private readonly SodPolicyInterface $sodPolicy,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly CapabilityAttenuator $attenuator = new CapabilityAttenuator(),
        private readonly int $maxHopDepth = 4,
        /** @var array<string, CapabilitySet> */
        private array $agentCeilings = []
    ) {
    }

    public function registerTargetCeiling(string $agentId, CapabilitySet $ceiling): void
    {
        $this->agentCeilings[$agentId] = $ceiling;
    }

    public function initiateHandoff(HandoffRequest $request, CapabilitySet $parentCapabilities): HandoffGrant
    {
        if ($request->hopDepth >= $this->maxHopDepth) {
            $this->auditWriter->appendEvent($request->parentRunId, 'HANDOFF_DENIED', ['reason' => 'MAX_HOP_DEPTH_EXCEEDED', 'hop_depth' => $request->hopDepth]);
            throw new AuthorizationDeniedException("Handoff hop depth {$request->hopDepth} meets or exceeds ceiling {$this->maxHopDepth} [MAX_HOP_DEPTH_EXCEEDED].");
        }
        if (strcasecmp($request->sourceAgentId, $request->targetAgentId) === 0) {
            throw new SodViolationException("Circular self-handoff rejected for '{$request->sourceAgentId}' [CIRCULAR_HANDOFF_DENIED].");
        }

        $lineage = $this->repository->listLineage($request->rootRunId);
        $priorActors = ['source' => [$request->sourceAgentId]];
        foreach ($lineage as $existing) {
            if ($existing->rootRunId !== $request->rootRunId) {
                throw new AuthorizationDeniedException('Cross-project/cross-run handoff rejected [CROSS_RUN_HANDOFF_DENIED].');
            }
            if (strcasecmp($existing->targetAgentId, $request->targetAgentId) === 0 && strcasecmp($existing->sourceAgentId, $request->sourceAgentId) === 0) {
                throw new SodViolationException("Duplicate circular handoff edge to '{$request->targetAgentId}' rejected [CIRCULAR_HANDOFF_DENIED].");
            }
            $priorActors['delegators'][] = $existing->sourceAgentId;
        }

        $this->sodPolicy->assertAllowed($request->taskId, $request->parentRunId, $request->targetAgentId, $request->targetRoleAction, $priorActors);
        $targetCeiling = $this->agentCeilings[$request->targetAgentId] ?? $request->requestedCapabilities;
        $effective = $this->attenuator->attenuate($parentCapabilities, $targetCeiling, $request->requestedCapabilities);

        $grant = new HandoffGrant(
            handoffId: 'HND-' . bin2hex(random_bytes(6)),
            rootRunId: $request->rootRunId,
            parentRunId: $request->parentRunId,
            childRunId: $request->parentRunId . '-h' . ($request->hopDepth + 1) . '-' . substr(bin2hex(random_bytes(3)), 0, 6),
            sourceAgentId: $request->sourceAgentId,
            targetAgentId: $request->targetAgentId,
            effectiveCapabilities: $effective,
            hopDepth: $request->hopDepth + 1,
            issuedAtUtc: gmdate('Y-m-d\TH:i:s\Z'),
            status: 'ACTIVE'
        );

        $this->repository->save($grant);
        $this->sodPolicy->recordParticipation($request->taskId, $request->parentRunId, $request->targetAgentId, $request->targetRoleAction);
        $this->auditWriter->appendEvent($grant->childRunId, 'HANDOFF_GRANTED', [
            'handoff_id' => $grant->handoffId,
            'root_run_id' => $grant->rootRunId,
            'parent_run_id' => $grant->parentRunId,
            'source_agent_id' => $grant->sourceAgentId,
            'target_agent_id' => $grant->targetAgentId,
            'hop_depth' => $grant->hopDepth,
            'actions' => $effective->actions,
        ]);

        return $grant;
    }

    public function completeHandoff(string $handoffId, string $outcome): void
    {
        $this->repository->completeHandoff($handoffId, $outcome);
        $this->auditWriter->appendEvent($handoffId, 'HANDOFF_COMPLETED', ['handoff_id' => $handoffId, 'outcome' => $outcome]);
    }

    public function listLineage(string $rootRunId): array
    {
        return $this->repository->listLineage($rootRunId);
    }
}
