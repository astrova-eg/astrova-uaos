<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Cli\Handlers;

use Throwable;
use UniversalAgentOS\Contracts\Cli\CliCommandHandlerInterface;
use UniversalAgentOS\Contracts\UaosRuntimeContainerInterface;
use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeFactory;
use UniversalAgentOS\Runtime\Cli\CliInput;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;
use UniversalAgentOS\Runtime\Orchestrator;
use UniversalAgentOS\Runtime\TaskEnvelope;

/**
 * Pure-PHP task orchestration handler booting through UaosRuntimeFactory cleanly (REM-H-05 / REM-B-03).
 */
final class RunCommandHandler implements CliCommandHandlerInterface
{
    public function __construct(private readonly ?Orchestrator $orchestrator = null)
    {
    }

    public function execute(CliInput $input, CliOutputWriter $output): int
    {
        $container = null;
        try {
            $root = $input->projectRoot ?: (string)getcwd();
            /** @var UaosRuntimeContainerInterface|null $container */
            $container = $this->orchestrator === null ? (new UaosRuntimeFactory())->createContainer('cli', $root) : null;
            $orchestrator = $this->orchestrator ?? $container->get(Orchestrator::class);

            $taskPrompt = (string)($input->getOption('prompt') ?: $input->getOption('task') ?: 'Diagnostic task');
            $agentId = $input->getOption('agent') ? (string)$input->getOption('agent') : null;
            $taskId = (string)($input->getOption('task') ?: 'CLI-TASK-' . bin2hex(random_bytes(4)));
            $stage = (int)($input->getOption('stage') ?: 1);
            $meta = [];
            if ($input->getOption('run')) {
                $meta['run_id'] = (string)$input->getOption('run');
            }
            if ((bool)$input->getOption('mutating', false)) {
                $meta['mutating'] = true;
            }
            if ((bool)$input->getOption('requires-gate4', false)) {
                $meta['requires_gate4'] = true;
            }
            if ((bool)$input->getOption('requires-gate5', false)) {
                $meta['requires_gate5'] = true;
            }
            $verifyRaw = $input->getOption('verify');
            if (is_string($verifyRaw) && trim($verifyRaw) !== '') {
                $meta['verification_categories'] = $this->parseCategories($verifyRaw);
            }
            $token = $input->getOption('gate4-token');

            $envelope = new TaskEnvelope(
                taskId: $taskId,
                taskPrompt: $taskPrompt,
                agentId: $agentId,
                stage: $stage,
                metadata: $meta,
                gate4Token: is_string($token) && trim($token) !== '' ? $token : null
            );
            $result = $orchestrator->execute($envelope);
            $output->info($result->output);
            return $result->exitCode;
        } catch (Throwable $e) {
            $output->error('[ERROR] ' . $e->getMessage());
            return 1;
        } finally {
            $container?->shutdown();
        }
    }

    /** @return array<int, VerificationCategory> */
    private function parseCategories(string $raw): array
    {
        $map = [
            'syntax' => VerificationCategory::SYNTAX_CHECK,
            'syntax_check' => VerificationCategory::SYNTAX_CHECK,
            'governance' => VerificationCategory::GOVERNANCE_CHECK,
            'governance_check' => VerificationCategory::GOVERNANCE_CHECK,
            'build' => VerificationCategory::BUILD_CHECK,
            'build_check' => VerificationCategory::BUILD_CHECK,
            'behavioral' => VerificationCategory::BEHAVIORAL_SUITE,
            'behavioral_suite' => VerificationCategory::BEHAVIORAL_SUITE,
            'security' => VerificationCategory::SECURITY_SUITE,
            'security_suite' => VerificationCategory::SECURITY_SUITE,
        ];
        $out = [];
        foreach (explode(',', $raw) as $part) {
            $key = strtolower(trim($part));
            if ($key === '') { continue; }
            $out[] = $map[$key] ?? throw new GovernanceViolationException("Unknown verification category '{$part}'.");
        }
        return $out;
    }
}
