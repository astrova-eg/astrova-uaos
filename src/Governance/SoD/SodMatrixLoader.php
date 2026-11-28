<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\SoD;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Loads the 8 constitutional Separation of Duties conflict rules cleanly (REM-C-02).
 */
final class SodMatrixLoader
{
    /** @var array<int, array{index: int, producing_depts: array<int, string>, producing_agents: array<int, string>, auditing_agent: string, prohibited: string}>|null */
    private ?array $rules = null;

    public function __construct(
        private readonly PathResolverInterface $pathResolver
    ) {
    }

    /**
     * @return array<int, array{index: int, producing_depts: array<int, string>, producing_agents: array<int, string>, auditing_agent: string, prohibited: string}>
     */
    public function loadRules(): array
    {
        if ($this->rules !== null) {
            return $this->rules;
        }
        $path = $this->pathResolver->getPackageResourcesDir() . DIRECTORY_SEPARATOR . 'registry' . DIRECTORY_SEPARATOR . 'matrix-separation-of-duties.json';
        if (!is_file($path)) {
            throw new GovernanceViolationException("Missing SoD matrix: {$path}");
        }
        $data = json_decode((string)file_get_contents($path), true);
        $rawRules = is_array($data) ? ($data['conflict_rules'] ?? null) : null;
        if (!is_array($rawRules) || count($rawRules) < 8 || ($data['enforcement'] ?? '') !== 'CONSTITUTIONAL_INVARIANT') {
            throw new GovernanceViolationException('Malformed matrix-separation-of-duties.json.');
        }

        $parsed = [];
        foreach ($rawRules as $i => $rule) {
            $prod = (string)($rule['producing_role'] ?? '');
            $aud = (string)($rule['auditing_role'] ?? '');
            $prohibited = (string)($rule['prohibited'] ?? '');
            if ($prod === '' || $aud === '' || $prohibited === '') {
                throw new GovernanceViolationException("Incomplete SoD rule at index {$i}.");
            }
            $depts = [];
            if (preg_match_all('/\bDepts?\s+([A-Z](?:\s*&\s*[A-Z])*)/i', $prod, $dm)) {
                foreach ($dm[1] as $group) {
                    foreach (preg_split('/\s*&\s*/', strtoupper($group)) ?: [] as $letter) {
                        if ($letter !== '') {
                            $depts[] = 'DEPT-' . trim($letter);
                        }
                    }
                }
            }
            preg_match_all('/\b([A-Z]+-\d+)\b/', $prod, $pm);
            preg_match('/\b(AUD-\d+)\b/', $aud, $am);
            $audId = $am[1] ?? '';
            if ($depts === [] || $audId === '') {
                throw new GovernanceViolationException("Could not parse department/auditor IDs in SoD rule {$i}.");
            }
            $parsed[] = [
                'index' => (int)$i,
                'producing_depts' => array_values(array_unique($depts)),
                'producing_agents' => array_values(array_unique($pm[1] ?? [])),
                'auditing_agent' => $audId,
                'prohibited' => $prohibited,
            ];
        }
        return $this->rules = $parsed;
    }
}
