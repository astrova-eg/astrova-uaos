<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Cli\Handlers;

use UniversalAgentOS\Contracts\Cli\CliCommandHandlerInterface;
use UniversalAgentOS\Contracts\EnvironmentSecurityInspectorInterface;
use UniversalAgentOS\Runtime\Cli\CliInput;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;
use UniversalAgentOS\Security\Doctor\EnvironmentSecurityInspector;

/**
 * Pure-PHP platform, storage, key, ACL, and dev-isolation preflight handler (REM-H-05 / REM-E-03).
 */
final class DoctorCommandHandler implements CliCommandHandlerInterface
{
    public function __construct(private readonly ?EnvironmentSecurityInspectorInterface $inspector = null)
    {
    }

    public function execute(CliInput $input, CliOutputWriter $output): int
    {
        $root = $input->projectRoot ?: (string)getcwd();
        $role = (string)($input->getOption('role') ?: 'cli');
        $report = ($this->inspector ?? new EnvironmentSecurityInspector())->inspect($root, $role);

        if ((bool)$input->getOption('json', false)) {
            $output->info((string)json_encode([
                'healthy' => $report->healthy,
                'role' => $report->role,
                'project_hash' => $report->projectHash,
                'project_sha256' => $report->projectSha256,
                'checks' => $report->checks,
                'blocking_errors' => $report->blockingErrors,
                'warnings' => $report->warnings,
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
            return $report->healthy ? 0 : 1;
        }

        foreach ($report->checks as $c) {
            $output->info("[{$c['status']}] {$c['id']}: {$c['message']}");
        }
        return $report->healthy ? 0 : 1;
    }
}
