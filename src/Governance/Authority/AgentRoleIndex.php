<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Authority;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Indexes canonical agent identities, tiers, departments, permissions, and skill allowlists.
 */
final class AgentRoleIndex
{
    /** @var array<string, array{id: string, tier: int, department_code: string, department_folder: string, role: string, permissions: array<int, string>, skills: array<int, string>}>|null */
    private ?array $agents = null;

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly AuthorityMatrixLoader $matrixLoader
    ) {
    }

    /**
     * @return array{id: string, tier: int, department_code: string, department_folder: string, role: string, permissions: array<int, string>, skills: array<int, string>}
     * @throws AuthorizationDeniedException
     */
    public function requireAgent(string $agentId): array
    {
        $agent = $this->findAgent($agentId);
        if ($agent === null) {
            throw new AuthorizationDeniedException(
                "Unknown or unregistered agent identity '{$agentId}' rejected by Authority PDP ["
                . AuthorizationDeniedException::CODE_AUTHORIZATION_DENIED . '].'
            );
        }
        return $agent;
    }

    /**
     * @return array{id: string, tier: int, department_code: string, department_folder: string, role: string, permissions: array<int, string>, skills: array<int, string>}|null
     */
    public function findAgent(string $agentId): ?array
    {
        $this->ensureLoaded();
        return $this->agents[$agentId] ?? null;
    }

    /** @return array<int, string> */
    public function getSkillAllowlist(string $agentId): array
    {
        $agent = $this->requireAgent($agentId);
        $matrix = $this->matrixLoader->load();
        $fromSkillReg = $matrix['skillsByAgent'][$agentId] ?? [];
        return array_values(array_unique(array_merge($agent['skills'], $fromSkillReg)));
    }

    public function count(): int
    {
        $this->ensureLoaded();
        return count($this->agents ?? []);
    }

    private function ensureLoaded(): void
    {
        if ($this->agents !== null) {
            return;
        }
        $matrix = $this->matrixLoader->load();
        $rows = $this->readAgentRows();
        $indexed = [];
        foreach ($rows as $row) {
            if (!is_array($row) || empty($row['id']) || empty($row['department_folder'])) {
                throw new GovernanceViolationException('Malformed agent entry inside agent-registry.json.');
            }
            $id = (string)$row['id'];
            $folder = (string)$row['department_folder'];
            $deptCode = $matrix['folderToDept'][$folder] ?? '';
            $tier = $matrix['deptTiers'][$deptCode] ?? (int)($row['tier'] ?? 0);
            if ($deptCode === '' || !isset($matrix['tierPermissions'][$tier])) {
                throw new GovernanceViolationException("Invalid department/tier binding for agent '{$id}'.");
            }
            $tierAllowed = $matrix['tierPermissions'][$tier];
            $declared = array_map('strval', (array)($row['permissions'] ?? []));
            $effective = array_values(array_intersect($declared !== [] ? $declared : $tierAllowed, $tierAllowed));
            if ($id === 'ORCH-001') {
                // HD-04: ORCH-001 is routing/orchestration only, never code mutation.
                $effective = array_values(array_diff($effective, ['write_code', 'author_migration']));
            }
            $indexed[$id] = [
                'id' => $id,
                'tier' => $tier,
                'department_code' => $deptCode,
                'department_folder' => $folder,
                'role' => (string)($row['role'] ?? ''),
                'permissions' => $effective,
                'skills' => array_values(array_map('strval', (array)($row['skills'] ?? []))),
            ];
        }
        $this->agents = $indexed;
    }

    /** @return array<int, mixed> */
    private function readAgentRows(): array
    {
        $res = $this->pathResolver->getPackageResourcesDir();
        $path = $res . DIRECTORY_SEPARATOR . 'registry' . DIRECTORY_SEPARATOR . 'agent-registry.json';
        if (!is_file($path)) {
            throw new GovernanceViolationException("Missing agent registry: {$path}");
        }
        $data = json_decode((string)file_get_contents($path), true);
        if (!is_array($data)) {
            throw new GovernanceViolationException("Corrupt agent registry: {$path}");
        }
        if (isset($data['shards']) && is_array($data['shards'])) {
            $merged = [];
            foreach ($data['shards'] as $shardRel) {
                $sp = $res . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, (string)$shardRel);
                $sd = is_file($sp) ? json_decode((string)file_get_contents($sp), true) : null;
                if (!is_array($sd)) {
                    throw new GovernanceViolationException("Invalid agent shard: {$sp}");
                }
                foreach ((array)($sd['agents'] ?? []) as $row) {
                    $merged[] = $row;
                }
            }
            return $merged;
        }
        return array_values((array)($data['agents'] ?? []));
    }
}
