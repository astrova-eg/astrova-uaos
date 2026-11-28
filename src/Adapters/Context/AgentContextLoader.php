<?php

declare(strict_types=1);

namespace UniversalAgentOS\Adapters\Context;

use UniversalAgentOS\Contracts\Adapters\AgentContextLoaderInterface;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\ProjectDiscoveryInterface;
use UniversalAgentOS\Contracts\SkillEngineInterface;
use UniversalAgentOS\DTO\LoadedAgentContext;
use UniversalAgentOS\Exceptions\AdapterException;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Governance\Authority\AuthorityMatrixLoader;
use UniversalAgentOS\Runtime\TaskEnvelope;

/**
 * Loads verified agent specifications, department charters, and allowlisted skills from canonical registries (REM-H-01).
 */
final class AgentContextLoader implements AgentContextLoaderInterface
{
    private readonly AgentRoleIndex $agentIndex;

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly AuthorityPolicyInterface $authorityPolicy,
        private readonly SkillEngineInterface $skillEngine,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly ?ProjectDiscoveryInterface $discovery = null,
        ?AgentRoleIndex $agentIndex = null
    ) {
        $this->agentIndex = $agentIndex ?? new AgentRoleIndex($pathResolver, new AuthorityMatrixLoader($pathResolver));
    }

    public function loadContext(TaskEnvelope $task): LoadedAgentContext
    {
        $agentId = trim((string)($task->agentId ?? ''));
        $runId = $task->taskId !== '' ? $task->taskId : 'ADAPTER-CTX';
        if ($agentId === '' || strtoupper($agentId) === 'A01') {
            $this->auditWriter->appendEvent($runId, 'ADAPTER_CONTEXT_DENIED', ['agent_id' => $agentId, 'reason' => 'Missing or prohibited legacy agent ID']);
            throw new AuthorizationDeniedException("Forbidden or missing agent identity '{$agentId}' rejected by AgentContextLoader.");
        }
        $this->agentIndex->requireAgent($agentId);
        $this->authorityPolicy->authorize($agentId, 'read_file', ['task_id' => $task->taskId], $runId);

        $resDir = $this->pathResolver->getPackageResourcesDir();
        $agentRow = $this->findAgentRegistryEntry($resDir, $agentId);
        $agentSpecMd = $this->loadVerifiedMarkdown($resDir . DIRECTORY_SEPARATOR . 'agents', (string)($agentRow['specification_path'] ?? ''), 'agent specification', $agentRow['specification_sha256'] ?? null);

        $deptFolder = (string)($agentRow['department_folder'] ?? '');
        $deptCode = $this->resolveDepartmentCode($resDir, $deptFolder);
        $deptSlug = strtolower(substr($deptFolder, 0, 1)) . '-' . str_replace('_', '-', substr($deptFolder, 2));
        $deptCharterMd = $this->loadVerifiedMarkdown($resDir . DIRECTORY_SEPARATOR . 'departments', "departments/dept-{$deptSlug}.md", 'department charter', null);

        $profile = $this->loadProjectProfile();
        $skillRes = $this->skillEngine->resolveSkills($agentId, $task->taskPrompt, $profile);
        $skills = (array)($skillRes['skills'] ?? []);

        $this->auditWriter->appendEvent($runId, 'ADAPTER_CONTEXT_LOADED', ['agent_id' => $agentId, 'department_code' => $deptCode, 'skill_count' => count($skills)]);
        return new LoadedAgentContext($agentId, $deptCode, $agentSpecMd, $deptCharterMd, $skills, $profile, $agentRow);
    }

    /** @return array<string, mixed> */
    private function findAgentRegistryEntry(string $resDir, string $agentId): array
    {
        $reg = json_decode((string)file_get_contents($resDir . DIRECTORY_SEPARATOR . 'registry' . DIRECTORY_SEPARATOR . 'agent-registry.json'), true);
        foreach ((array)($reg['agents'] ?? []) as $row) {
            if (is_array($row) && ($row['id'] ?? '') === $agentId) {
                return $row;
            }
        }
        throw new AdapterException("Agent '{$agentId}' entry absent from canonical agent-registry.json.");
    }

    private function resolveDepartmentCode(string $resDir, string $deptFolder): string
    {
        $reg = json_decode((string)file_get_contents($resDir . DIRECTORY_SEPARATOR . 'registry' . DIRECTORY_SEPARATOR . 'department-registry.json'), true);
        foreach ((array)($reg['departments'] ?? []) as $d) {
            if (is_array($d) && ($d['folder'] ?? '') === $deptFolder) {
                return (string)$d['code'];
            }
        }
        throw new AdapterException("Department folder '{$deptFolder}' missing from canonical department-registry.json.");
    }

    private function loadVerifiedMarkdown(string $allowedRoot, string $relSpecPath, string $label, mixed $expectedSha): string
    {
        if ($relSpecPath === '' || str_contains($relSpecPath, '..') || str_contains($relSpecPath, "\0")) {
            throw new AdapterException("Invalid canonical {$label} path '{$relSpecPath}'.");
        }
        $resRoot = realpath($this->pathResolver->getPackageResourcesDir());
        $allowedReal = realpath($allowedRoot);
        $target = $resRoot !== false ? realpath($resRoot . DIRECTORY_SEPARATOR . ltrim($relSpecPath, '/\\')) : false;
        if ($allowedReal === false || $target === false || !str_starts_with(strtolower($target), strtolower($allowedReal) . DIRECTORY_SEPARATOR)) {
            throw new AdapterException("Missing or escaping {$label} file '{$relSpecPath}'.");
        }
        $content = file_get_contents($target);
        if (!is_string($content) || trim($content) === '') {
            throw new AdapterException("Empty or unreadable {$label} file '{$relSpecPath}'.");
        }
        if (is_string($expectedSha) && $expectedSha !== '' && !hash_equals(strtolower($expectedSha), hash('sha256', $content))) {
            throw new AdapterException("SHA-256 verification failed on {$label} '{$relSpecPath}'.");
        }
        return $content;
    }

    /** @return array<string, mixed> */
    private function loadProjectProfile(): array
    {
        $path = $this->pathResolver->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'project-profile.json';
        if (is_file($path)) {
            $data = json_decode((string)file_get_contents($path), true);
            if (is_array($data)) { return $data; }
        }
        return $this->discovery?->discover($this->pathResolver->getProjectRootDir()) ?? [];
    }
}
