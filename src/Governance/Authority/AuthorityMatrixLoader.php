<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Authority;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Loads and validates immutable authority, department, and skill matrices from package resources.
 */
final class AuthorityMatrixLoader
{
    /** @var array{tierPermissions: array<int, array<int, string>>, deptTiers: array<string, int>, folderToDept: array<string, string>, tier1Agents: array<int, string>, skillsByAgent: array<string, array<int, string>>}|null */
    private ?array $cached = null;

    public function __construct(
        private readonly PathResolverInterface $pathResolver
    ) {
    }

    /**
     * @return array{tierPermissions: array<int, array<int, string>>, deptTiers: array<string, int>, folderToDept: array<string, string>, tier1Agents: array<int, string>, skillsByAgent: array<string, array<int, string>>}
     */
    public function load(): array
    {
        if ($this->cached !== null) {
            return $this->cached;
        }

        $res = $this->pathResolver->getPackageResourcesDir();
        $matrix = $this->readJson($res . DIRECTORY_SEPARATOR . 'registry' . DIRECTORY_SEPARATOR . 'matrix-authority-permissions.json');
        $depts = $this->readJson($res . DIRECTORY_SEPARATOR . 'registry' . DIRECTORY_SEPARATOR . 'department-registry.json');
        $skills = $this->readSkillCatalog($res);

        $tiersNode = $matrix['tiers'] ?? null;
        if (!is_array($tiersNode) || count($tiersNode) < 4) {
            throw new GovernanceViolationException('Malformed matrix-authority-permissions.json: missing tiers.');
        }

        $tierPermissions = [];
        $tier1Agents = [];
        foreach ($tiersNode as $label => $spec) {
            if (!is_array($spec) || !preg_match('/Tier\s+(\d+)/i', (string)$label, $m)) {
                throw new GovernanceViolationException("Invalid authority tier entry: {$label}");
            }
            $tier = (int)$m[1];
            $perms = array_values(array_map('strval', (array)($spec['permissions'] ?? [])));
            if ($perms === []) {
                throw new GovernanceViolationException("Authority tier {$tier} defines zero permissions.");
            }
            $tierPermissions[$tier] = $perms;
            if ($tier === 1) {
                $tier1Agents = array_values(array_map('strval', (array)($spec['agents'] ?? [])));
            }
        }

        $deptTiers = [];
        $folderToDept = [];
        foreach ((array)($depts['departments'] ?? []) as $dept) {
            if (!is_array($dept) || empty($dept['code']) || empty($dept['folder']) || !isset($dept['tier'])) {
                throw new GovernanceViolationException('Malformed entry inside department-registry.json.');
            }
            $code = (string)$dept['code'];
            $deptTiers[$code] = (int)$dept['tier'];
            $folderToDept[(string)$dept['folder']] = $code;
        }
        if ($deptTiers === []) {
            throw new GovernanceViolationException('Empty department-registry.json.');
        }

        $skillsByAgent = [];
        foreach ($skills as $skill) {
            if (!is_array($skill) || empty($skill['id'])) {
                continue;
            }
            $sid = (string)$skill['id'];
            $slug = basename((string)($skill['file_path'] ?? ''), '.md');
            foreach ((array)($skill['target_agents'] ?? []) as $aid) {
                $idStr = (string)$aid;
                $skillsByAgent[$idStr][] = $sid;
                if ($slug !== '') {
                    $skillsByAgent[$idStr][] = $slug;
                }
            }
        }

        return $this->cached = [
            'tierPermissions' => $tierPermissions,
            'deptTiers' => $deptTiers,
            'folderToDept' => $folderToDept,
            'tier1Agents' => $tier1Agents,
            'skillsByAgent' => $skillsByAgent,
        ];
    }

    /** @return array<int, mixed> */
    private function readSkillCatalog(string $resDir): array
    {
        $path = $resDir . DIRECTORY_SEPARATOR . 'registry' . DIRECTORY_SEPARATOR . 'skill-registry.json';
        $data = $this->readJson($path);
        if (isset($data['shards']) && is_array($data['shards'])) {
            $merged = [];
            foreach ($data['shards'] as $shardRel) {
                $shard = $this->readJson($resDir . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, (string)$shardRel));
                foreach ((array)($shard['skills'] ?? []) as $row) {
                    $merged[] = $row;
                }
            }
            return $merged;
        }
        return array_values((array)($data['skills'] ?? []));
    }

    /** @return array<string, mixed> */
    private function readJson(string $filePath): array
    {
        if (!is_file($filePath)) {
            throw new GovernanceViolationException("Required governance matrix missing: {$filePath}");
        }
        $raw = file_get_contents($filePath);
        $decoded = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($decoded)) {
            throw new GovernanceViolationException("Corrupt governance JSON file: {$filePath}");
        }
        return $decoded;
    }
}
