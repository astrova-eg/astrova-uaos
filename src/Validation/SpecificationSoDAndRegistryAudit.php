<?php

declare(strict_types=1);

namespace UniversalAgentOS\Validation;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Governance\SoD\SodMatrixLoader;
use UniversalAgentOS\Runtime\PathResolver;

/**
 * Verifies canonical agent/skill registries, workflow SoD bindings, and Dept M integrity without hardcoded passes (REM-D-01).
 */
final class SpecificationSoDAndRegistryAudit
{
    private readonly SodMatrixLoader $sodLoader;

    public function __construct(
        private readonly string $resourcesDir,
        ?PathResolverInterface $resolver = null
    ) {
        $pr = $resolver ?? new PathResolver();
        $this->sodLoader = new SodMatrixLoader($pr);
    }

    /** @param list<array<string, mixed>> $findings */
    public function auditRegistries(array &$findings): void
    {
        $agFile = $this->resourcesDir . '/registry/agent-registry.json';
        if (!is_file($agFile)) {
            $findings[] = $this->finding('AGENT-REGISTRY-EXISTS', 'BLOCKER', 'registry/agent-registry.json', false, 'Agent registry file missing');
            return;
        }
        $agData = json_decode((string)file_get_contents($agFile), true);
        $agents = (array)($agData['agents'] ?? []);
        $findings[] = $this->finding('AGENT-COUNT-112', 'BLOCKER', 'registry/agent-registry.json', count($agents) === 112, 'Total agents: ' . count($agents));

        $missing = [];
        foreach ($agents as $ag) {
            if (!str_contains((string)($ag['governance_inheritance'] ?? ''), 'SHARED-AGENT-GOVERNANCE-CORE.md')) {
                $missing[] = (string)($ag['id'] ?? 'unknown');
            }
        }
        $findings[] = $this->finding('GOVERNANCE-CORE-INHERITANCE', 'BLOCKER', 'registry/agent-registry.json', $missing === [], $missing === [] ? '100% inherit core' : 'Missing: ' . implode(',', array_slice($missing, 0, 3)));

        $skFile = $this->resourcesDir . '/registry/skill-registry.json';
        if (!is_file($skFile)) {
            $findings[] = $this->finding('SKILL-COUNT-23', 'BLOCKER', 'registry/skill-registry.json', false, 'Skill registry missing');
            return;
        }
        $skills = (array)(json_decode((string)file_get_contents($skFile), true)['skills'] ?? []);
        $findings[] = $this->finding('SKILL-COUNT-23', 'BLOCKER', 'registry/skill-registry.json', count($skills) === 23, 'Total skills: ' . count($skills));
        $badSkills = array_filter($skills, fn (array $s): bool => !is_file($this->resourcesDir . '/skills/' . basename((string)($s['file_path'] ?? ''))));
        $findings[] = $this->finding('SKILL-PHYSICAL-FILES-RESOLVE', 'BLOCKER', 'skills/', $badSkills === [], $badSkills === [] ? 'All 23 skill markdown files present' : 'Missing skill files');
    }

    /** @param list<array<string, mixed>> $findings */
    public function auditSeparationOfDuties(array &$findings): void
    {
        $rules = $this->sodLoader->loadRules();
        $ruleCountOk = count($rules) >= 8;
        $archAuditRuleBound = false;
        foreach ($rules as $r) {
            if (is_array($r) && in_array('DEPT-A', $r['producing_depts'] ?? [], true) && ($r['auditing_agent'] ?? '') === 'AUD-001') {
                $archAuditRuleBound = true;
            }
        }
        $wf6 = is_file($this->resourcesDir . '/workflows/06-atomic-task-review.md') ? (string)file_get_contents($this->resourcesDir . '/workflows/06-atomic-task-review.md') : '';
        $wf8 = is_file($this->resourcesDir . '/workflows/08-implementation-plan-review.md') ? (string)file_get_contents($this->resourcesDir . '/workflows/08-implementation-plan-review.md') : '';
        $g2Ok = $ruleCountOk && $wf6 !== '' && str_contains($wf6, 'STD-001') && str_contains($wf6, 'ORCH-001');
        $g3Ok = $ruleCountOk && $archAuditRuleBound && $wf8 !== '' && str_contains($wf8, 'ARCH-001') && str_contains($wf8, 'LARCH-001');

        $findings[] = $this->finding('SOD-GATE-2-INDEPENDENCE', 'CRITICAL', 'workflows/06-atomic-task-review.md', $g2Ok, $g2Ok ? 'SoD matrix + workflow 06 enforce ORCH-001 != STD-001' : 'Workflow 06 or SoD matrix missing Gate 2 independence');
        $findings[] = $this->finding('SOD-GATE-3-INDEPENDENCE', 'CRITICAL', 'workflows/08-implementation-plan-review.md', $g3Ok, $g3Ok ? 'SoD matrix + workflow 08 enforce independent ARCH-001 Gate 3 approval' : 'Workflow 08 or SoD matrix missing Gate 3 independence');

        $deptMFiles = glob($this->resourcesDir . '/agents/dept-m*/*.md') ?: glob($this->resourcesDir . '/agents/M_*/*.md') ?: [];
        $findings[] = $this->finding('SOD-DEPT-M-AUDITORS-COUNT', 'CRITICAL', 'agents/M_independent_audit/', count($deptMFiles) === 8, 'Found: ' . count($deptMFiles));
    }

    /** @return array<string, mixed> */
    private function finding(string $id, string $sev, string $comp, bool $passed, string $actual): array
    {
        return ['rule_id' => $id, 'severity' => $sev, 'component' => $comp, 'passed' => $passed, 'actual' => $actual];
    }
}
