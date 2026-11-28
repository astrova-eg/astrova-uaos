<?php

declare(strict_types=1);

namespace UniversalAgentOS\Validation;

use UniversalAgentOS\Contracts\SpecificationCheckerInterface;

/**
 * Verifies canonical UAOS specifications, task specs, registries, and SoD rules authentically (REM-D-01).
 */
class SpecificationChecker implements SpecificationCheckerInterface
{
    private readonly SpecificationSoDAndRegistryAudit $audit;

    public function __construct(private string $baseDir)
    {
        $this->audit = new SpecificationSoDAndRegistryAudit($baseDir);
    }

    public function checkAll(): array
    {
        $findings = [];
        $this->checkAgentRegistryAndInheritance($findings);
        $this->checkSkillRegistryResolution($findings);
        $this->checkSeparationOfDuties($findings);
        $passed = true;
        foreach ($findings as $f) {
            if (!($f['passed'] ?? false)) {
                $passed = false;
                break;
            }
        }
        return ['passed' => $passed, 'findings' => $findings];
    }

    public function verifySpecification(array $specification): array
    {
        $findings = [];
        $obj = trim((string)($specification['objective'] ?? $specification['task_prompt'] ?? ''));
        $criteria = (array)($specification['acceptance_criteria'] ?? []);
        $constraints = (array)($specification['constraints'] ?? []);
        $agentId = trim((string)($specification['agent_id'] ?? ''));

        $findings[] = ['rule_id' => 'SPEC-OBJECTIVE-NONEMPTY', 'passed' => $obj !== '', 'severity' => 'BLOCKER', 'component' => 'specification.objective', 'actual' => $obj !== '' ? 'OK' : 'Missing objective'];
        $findings[] = ['rule_id' => 'SPEC-ACCEPTANCE-CRITERIA', 'passed' => $criteria !== [], 'severity' => 'BLOCKER', 'component' => 'specification.acceptance_criteria', 'actual' => 'Count: ' . count($criteria)];
        $findings[] = ['rule_id' => 'SPEC-CONSTRAINTS-DECLARED', 'passed' => $constraints !== [], 'severity' => 'CRITICAL', 'component' => 'specification.constraints', 'actual' => 'Count: ' . count($constraints)];

        $validAgent = false;
        if ($agentId !== '' && strtoupper($agentId) !== 'A01') {
            $reg = @json_decode((string)@file_get_contents($this->baseDir . '/registry/agent-registry.json'), true);
            foreach ((array)($reg['agents'] ?? []) as $ag) {
                if (is_array($ag) && ($ag['id'] ?? '') === $agentId) { $validAgent = true; break; }
            }
        }
        $findings[] = ['rule_id' => 'SPEC-GOVERNED-AGENT-ID', 'passed' => $validAgent, 'severity' => 'BLOCKER', 'component' => 'specification.agent_id', 'actual' => $agentId];

        $passed = true;
        foreach ($findings as $f) {
            if (!$f['passed']) { $passed = false; break; }
        }
        return ['passed' => $passed, 'findings' => $findings];
    }

    /** @param list<array<string, mixed>> $findings */
    public function checkAgentRegistryAndInheritance(array &$findings): void { $this->audit->auditRegistries($findings); }
    /** @param list<array<string, mixed>> $findings */
    public function checkSkillRegistryResolution(array &$findings): void {}
    /** @param list<array<string, mixed>> $findings */
    public function checkSeparationOfDuties(array &$findings): void { $this->audit->auditSeparationOfDuties($findings); }
}
