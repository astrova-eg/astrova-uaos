<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime;

use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\SkillEngineInterface;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Stack-aware skill discovery, allowlist authorization, and SHA-256 tamper verification engine (REM-C-03).
 */
class SkillEngine implements SkillEngineInterface
{
    private SkillRegistryLoader $loader;
    private SkillDigestVerifier $verifier;

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly AuthorityPolicyInterface $authorityPolicy,
        ?SkillRegistryLoader $loader = null,
        ?SkillDigestVerifier $verifier = null
    ) {
        $this->loader = $loader ?? new SkillRegistryLoader($pathResolver);
        $this->verifier = $verifier ?? new SkillDigestVerifier();
    }

    public function resolveSkills(string $agentId, string $taskPrompt, array $projectProfile = [], int $contextBudget = 45000): array
    {
        $this->authorityPolicy->authorize($agentId, 'read_file', ['component' => 'skill_engine'], 'SKILL-RESOLVE');
        [$selected, $audit] = [[], []];
        $tech = (array)($projectProfile['technologies'] ?? []);
        [$frontend, $database, $testing] = [(string)($tech['frontend_framework'] ?? ''), (string)($tech['database_engine'] ?? ''), (string)($tech['testing_framework'] ?? '')];

        foreach ($this->listAvailableSkills() as $name => $skill) {
            $content = $this->verifier->verifyAndRead((string)$skill['path'], (array)$skill['metadata']);
            if ($this->shouldExcludeSkill($name, $frontend, $database, $testing)) {
                $audit[$name] = ['decision' => 'EXCLUDED', 'reason' => 'Incompatible with detected project stack'];
                continue;
            }
            try {
                $this->authorityPolicy->authorizeSkill($agentId, (string)$skill['id'], 'SKILL-RESOLVE');
            } catch (AuthorizationDeniedException) {
                $audit[$name] = ['decision' => 'EXCLUDED', 'reason' => "Skill '{$skill['id']}' not allowlisted for agent '{$agentId}'"];
                continue;
            }
            if ($this->isRelevant($name, $taskPrompt)) {
                $selected[$name] = $content;
                $audit[$name] = ['decision' => 'INCLUDED', 'reason' => 'Allowlisted and matches task/stack', 'length' => strlen($content)];
            } else {
                $audit[$name] = ['decision' => 'EXCLUDED', 'reason' => 'Irrelevant to active task'];
            }
        }

        if (array_sum(array_map('strlen', $selected)) > $contextBudget) {
            $selected = $this->compactSkills($selected, $contextBudget, $audit);
        }
        return ['skills' => $selected, 'audit' => $audit, 'total_characters' => array_sum(array_map('strlen', $selected))];
    }

    public function loadSkillForAgent(string $agentId, string $skillIdentifier, string $runId = 'SKILL-LOAD'): string
    {
        $available = $this->listAvailableSkills();
        $target = $available[$skillIdentifier] ?? null;
        if ($target === null) {
            foreach ($available as $entry) {
                if ((string)$entry['id'] === $skillIdentifier) {
                    $target = $entry;
                    break;
                }
            }
        }
        if ($target === null) {
            throw new GovernanceViolationException("Unknown canonical skill identifier '{$skillIdentifier}'.");
        }
        $this->authorityPolicy->authorizeSkill($agentId, (string)$target['id'], $runId);
        return $this->verifier->verifyAndRead((string)$target['path'], (array)$target['metadata']);
    }

    public function listAvailableSkills(): array
    {
        return $this->loader->loadAll();
    }

    public function isStackCompatible(array $skillMetadata, array $projectProfile): bool
    {
        $applicable = (array)($skillMetadata['applicable_stacks'] ?? []);
        return $applicable === [] || in_array((string)(($projectProfile['technologies'] ?? [])['backend_framework'] ?? 'generic_php'), $applicable, true);
    }

    private function shouldExcludeSkill(string $name, string $frontend, string $database, string $testing): bool
    {
        return (in_array($frontend, ['filament', 'livewire'], true) && (str_contains($name, 'vue-inertia') || str_contains($name, 'react')))
            || ($frontend === 'vue_inertia' && str_contains($name, 'filament-livewire'))
            || ($database === 'mysql' && str_contains($name, 'postgresql'))
            || ($database === 'postgresql' && str_contains($name, 'mysql'))
            || ($testing === 'pest' && str_contains($name, 'phpunit-generic'));
    }

    private function isRelevant(string $name, string $prompt): bool
    {
        if (in_array($name, ['secure-coding-standards', 'php-engineering-standards', 'laravel-engineering-standards'], true)) {
            return true;
        }
        $p = strtolower($prompt);
        foreach (explode(' ', str_replace('-', ' ', $name)) as $word) {
            if (strlen($word) > 3 && str_contains($p, $word)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array<string, string> $skills
     * @param array<string, array<string, mixed>> $audit
     * @return array<string, string>
     */
    private function compactSkills(array $skills, int $budget, array &$audit): array
    {
        $compacted = [];
        $sliceLength = (int)($budget / max(1, count($skills)));
        foreach ($skills as $name => $content) {
            $trimmed = substr($content, 0, $sliceLength) . "\n\n... [Skill compacted to respect token budget]";
            $compacted[$name] = $trimmed;
            $audit[$name]['decision'] = 'COMPACTED';
            $audit[$name]['compacted_length'] = strlen($trimmed);
        }
        return $compacted;
    }
}
