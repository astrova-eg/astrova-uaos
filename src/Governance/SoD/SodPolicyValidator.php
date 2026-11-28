<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\SoD;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\SodPolicyInterface;
use UniversalAgentOS\Exceptions\SodViolationException;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Governance\Authority\AuthorityMatrixLoader;

/**
 * Enforces all 8 Separation of Duties matrix rules plus self-approval blocking (REM-C-02).
 */
final class SodPolicyValidator implements SodPolicyInterface
{
    private const PRODUCER_ROLES = [
        'create', 'produce', 'author', 'write_code', 'write_file', 'author_migration',
        'design', 'architect', 'implement', 'submit', 'deploy_prepare', 'create_test',
    ];

    private const CERTIFIER_ROLES = [
        'review', 'code_review', 'audit', 'audit_deliverables', 'approve', 'certify',
        'verify_dod', 'issue_closure_certificate', 'grant_gate_clearance',
        'gate_0', 'gate_1', 'gate_2', 'gate_3', 'gate_4', 'gate_5', 'authorize_release',
    ];

    private SodMatrixLoader $matrixLoader;
    private AgentRoleIndex $agentIndex;
    private TaskActorLedger $ledger;

    public function __construct(
        PathResolverInterface $pathResolver,
        private readonly AuditLogWriterInterface $auditWriter,
        ?SodMatrixLoader $matrixLoader = null,
        ?AgentRoleIndex $agentIndex = null,
        ?TaskActorLedger $ledger = null
    ) {
        $this->matrixLoader = $matrixLoader ?? new SodMatrixLoader($pathResolver);
        $this->agentIndex = $agentIndex ?? new AgentRoleIndex($pathResolver, new AuthorityMatrixLoader($pathResolver));
        $this->ledger = $ledger ?? new TaskActorLedger();
    }

    public function recordParticipation(string $taskId, string $runId, string $agentId, string $roleAction): void
    {
        $this->agentIndex->requireAgent($agentId);
        $this->ledger->record($taskId, $runId, $agentId, strtolower($roleAction));
        $this->auditWriter->appendEvent($runId, 'SOD_PARTICIPATION', [
            'agent_id' => $agentId, 'task_id' => $taskId, 'role_action' => strtolower($roleAction),
        ]);
    }

    public function getRunParticipations(string $taskId, string $runId): array
    {
        return $this->ledger->getParticipations($taskId, $runId);
    }

    public function assertAllowed(string $taskId, string $runId, string $candidateAgentId, string $targetRoleAction, array $priorActors = []): void
    {
        $candidate = $this->agentIndex->findAgent($candidateAgentId);
        if ($candidate === null) {
            $this->deny($taskId, $runId, $candidateAgentId, $targetRoleAction, "Unknown candidate agent '{$candidateAgentId}'.");
        }
        $target = strtolower($targetRoleAction);
        $merged = $this->mergeActors($this->ledger->getParticipations($taskId, $runId), $priorActors);
        $producers = $this->collectActors($merged, self::PRODUCER_ROLES);
        $certifiers = $this->collectActors($merged, self::CERTIFIER_ROLES);

        if ($this->isCertifier($target) && in_array($candidateAgentId, $producers, true)) {
            $this->deny($taskId, $runId, $candidateAgentId, $target, "Self-review/self-certification prohibited: '{$candidateAgentId}' produced work on {$taskId}.");
        }
        if ($this->isProducer($target) && in_array($candidateAgentId, $certifiers, true)) {
            $this->deny($taskId, $runId, $candidateAgentId, $target, "Conflict: certifier '{$candidateAgentId}' cannot mutate work in {$taskId}.");
        }

        if ($this->isCertifier($target)) {
            $this->checkMatrixRules($taskId, $runId, $candidate, $target, $producers);
        }

        $this->auditWriter->appendEvent($runId, 'SOD_ALLOW', [
            'agent_id' => $candidateAgentId, 'task_id' => $taskId, 'target_role_action' => $target, 'department' => $candidate['department_code'],
        ]);
    }

    /** @param array{id: string, tier: int, department_code: string} $candidate @param array<int, string> $producers */
    private function checkMatrixRules(string $taskId, string $runId, array $candidate, string $target, array $producers): void
    {
        $rules = $this->matrixLoader->loadRules();
        $isAuditTarget = str_contains($target, 'audit') || str_contains($target, 'gate_3') || str_contains($target, 'gate_5') || str_contains($target, 'approve');
        foreach ($producers as $producerId) {
            $prod = $this->agentIndex->findAgent($producerId);
            if ($prod === null) {
                continue;
            }
            foreach ($rules as $rule) {
                if (!in_array($prod['department_code'], $rule['producing_depts'], true) && !in_array($producerId, $rule['producing_agents'], true)) { continue; }
                if (in_array($candidate['department_code'], $rule['producing_depts'], true) && $isAuditTarget) {
                    $this->deny($taskId, $runId, $candidate['id'], $target, "SoD rule #{$rule['index']} blocks '{$candidate['department_code']}' from auditing its own domain: {$rule['prohibited']}");
                }
            }
        }
        if (str_contains($target, 'audit') && $candidate['department_code'] !== 'DEPT-M') {
            $this->deny($taskId, $runId, $candidate['id'], $target, "Independent audit action '{$target}' requires Dept M (AUD-*), rejected '{$candidate['department_code']}'.");
        }
    }

    /** @param array<string, array<int, string>> $ledger @param array<string, array<int, string>|string> $extra @return array<string, array<int, string>> */
    private function mergeActors(array $ledger, array $extra): array
    {
        foreach ($extra as $role => $val) {
            $r = strtolower((string)$role);
            $ledger[$r] = array_values(array_unique(array_merge($ledger[$r] ?? [], is_array($val) ? array_map('strval', $val) : [(string)$val])));
        }
        return $ledger;
    }

    /** @param array<string, array<int, string>> $merged @param array<int, string> $rolePool @return array<int, string> */
    private function collectActors(array $merged, array $rolePool): array
    {
        $out = [];
        foreach ($merged as $role => $actors) {
            if (in_array($role, $rolePool, true) || array_filter($rolePool, static fn (string $k): bool => str_contains($role, $k)) !== []) { $out = array_merge($out, $actors); }
        }
        return array_values(array_unique($out));
    }

    private function isCertifier(string $role): bool
    {
        return in_array($role, self::CERTIFIER_ROLES, true) || str_contains($role, 'audit') || str_contains($role, 'gate_') || str_contains($role, 'review') || str_contains($role, 'approv');
    }

    private function isProducer(string $role): bool
    {
        return in_array($role, self::PRODUCER_ROLES, true) || str_contains($role, 'write') || str_contains($role, 'author');
    }

    private function deny(string $taskId, string $runId, string $agentId, string $role, string $reason): never
    {
        $this->auditWriter->appendEvent($runId, 'SOD_DENY', ['agent_id' => $agentId, 'task_id' => $taskId, 'target_role_action' => $role, 'reason' => $reason]);
        throw new SodViolationException($reason . ' [' . SodViolationException::CODE_SOD_VIOLATION . ']');
    }
}
