<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Loads canonical non-deprecated skills exclusively from shipped package resources (REM-C-03).
 */
final class SkillRegistryLoader
{
    /** @var array<string, array{id: string, name: string, path: string, metadata: array<string, mixed>}>|null */
    private ?array $cached = null;

    public function __construct(
        private readonly PathResolverInterface $pathResolver
    ) {
    }

    /** @return array<string, array{id: string, name: string, path: string, metadata: array<string, mixed>}> */
    public function loadAll(): array
    {
        if ($this->cached !== null) {
            return $this->cached;
        }
        $resourcesDir = $this->pathResolver->getPackageResourcesDir();
        $registryFile = $resourcesDir . DIRECTORY_SEPARATOR . 'registry' . DIRECTORY_SEPARATOR . 'skill-registry.json';
        if (!is_file($registryFile)) {
            throw new GovernanceViolationException("Canonical skill registry missing: {$registryFile}");
        }
        $data = json_decode((string)file_get_contents($registryFile), true);
        if (!is_array($data) || ($data['deprecated'] ?? false) === true) {
            throw new GovernanceViolationException('Canonical skill-registry.json is corrupt or marked deprecated.');
        }
        $skillsDirReal = realpath($resourcesDir . DIRECTORY_SEPARATOR . 'skills');
        if ($skillsDirReal === false) {
            throw new GovernanceViolationException('Package skills directory missing.');
        }

        $registry = [];
        foreach ((array)($data['skills'] ?? []) as $item) {
            if (!is_array($item)) {
                continue;
            }
            $filePath = (string)($item['file_path'] ?? '');
            $file = basename($filePath);
            $slug = basename($filePath, '.md');
            $name = $slug !== '' ? $slug : (string)($item['id'] ?? '');
            $candidate = $skillsDirReal . DIRECTORY_SEPARATOR . $file;
            $realCandidate = realpath($candidate);
            $resolvedPath = ($realCandidate !== false && str_starts_with(strtolower($realCandidate), strtolower($skillsDirReal)))
                ? $realCandidate
                : $candidate;
            $registry[$name] = [
                'id' => (string)($item['id'] ?? $name),
                'name' => $name,
                'path' => $resolvedPath,
                'metadata' => $item,
            ];
        }
        return $this->cached = $registry;
    }
}
