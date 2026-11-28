<?php

declare(strict_types=1);

namespace UniversalAgentOS\Verification;

use UniversalAgentOS\Contracts\CommandPolicyInterface;
use UniversalAgentOS\DTO\ValidatedCommand;
use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\DTO\VerificationPlan;

/**
 * Table-driven command resolver mapping Section 19 VerificationCategories to allowlisted non-shell commands (REM-D-04).
 */
final class CategoryCommandResolver
{
    /** @var array<string, array<int, string>> */
    private const CATEGORY_TEMPLATES = [
        VerificationCategory::SYNTAX_CHECK->value => ['php', '-l', '{lint_target}'],
        VerificationCategory::GOVERNANCE_CHECK->value => ['composer', 'validate', '--no-interaction'],
        VerificationCategory::BUILD_CHECK->value => ['composer', 'validate', '--strict', '--no-interaction'],
        VerificationCategory::BEHAVIORAL_SUITE->value => ['php', '-v'],
        VerificationCategory::SECURITY_SUITE->value => ['git', 'status'],
    ];

    public function __construct(
        private readonly CommandPolicyInterface $commandPolicy,
        private readonly string $agentId = 'ORCH-001'
    ) {
    }

    public function resolve(VerificationCategory $category, VerificationPlan $plan): ValidatedCommand
    {
        $override = $plan->projectProfile['category_commands'][$category->value] ?? null;
        if (is_array($override) && $override !== []) {
            $argv = array_values(array_map('strval', $override));
        } else {
            $template = self::CATEGORY_TEMPLATES[$category->value];
            $lintTarget = (string)($plan->projectProfile['lint_target'] ?? $this->detectLintTarget($plan->projectRoot));
            $argv = array_map(
                static fn (string $token): string => str_replace('{lint_target}', $lintTarget, $token),
                $template
            );
        }

        return $this->commandPolicy->evaluate($argv, $plan->projectRoot, $this->agentId, $plan->runId);
    }

    private function detectLintTarget(string $projectRoot): string
    {
        foreach (['bin/agent-os', 'index.php', 'artisan', 'public/index.php', 'bootstrap/app.php', 'server.php'] as $rel) {
            if (is_file($projectRoot . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel))) {
                return $rel;
            }
        }
        foreach (['/*.php', '/src/*.php'] as $pattern) {
            $matches = glob($projectRoot . $pattern) ?: [];
            if ($matches !== []) {
                sort($matches, SORT_STRING);
                return ltrim(str_replace('\\', '/', substr($matches[0], strlen(rtrim($projectRoot, '/\\')))), '/');
            }
        }
        if (is_file($projectRoot . DIRECTORY_SEPARATOR . 'composer.json')) {
            return 'composer.json';
        }
        return 'index.php';
    }
}
