<?php

declare(strict_types=1);

namespace UniversalAgentOS\Provisioning;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\EnvironmentIncompatibleException;
use UniversalAgentOS\Runtime\PathResolver;

/**
 * Reversible HD-03 Option 1 Windows host teardown plan; refuses real OS mutations without P-3 authorization (REM-G-01).
 */
final class HostDeprovisioner
{
    /** @var callable(array<int, string>): array{exit: int, output: string}|null */
    private $executor;

    /** @param callable(array<int, string>): array{exit: int, output: string}|null $executor */
    public function __construct(
        private readonly ?PathResolverInterface $pathResolver = null,
        ?callable $executor = null
    ) {
        $this->executor = $executor;
    }

    /** @return array<string, mixed> */
    public function deprovision(string $projectRoot, bool $dryRun = true, bool $p3Authorized = false): array
    {
        $resolver = $this->pathResolver ?? new PathResolver(projectRootDir: $projectRoot);
        $hash = $resolver->getProjectHash();
        $runnerSvc = "uaos-runner-{$hash}";
        $auditSvc = "uaos-audit-{$hash}";

        $commands = [
            ['sc.exe', 'stop', $runnerSvc],
            ['sc.exe', 'delete', $runnerSvc],
            ['sc.exe', 'stop', $auditSvc],
            ['sc.exe', 'delete', $auditSvc],
        ];

        $plan = [
            'status' => $dryRun ? 'DRY_RUN_PLANNED' : 'DEPROVISIONED',
            'project_root' => $resolver->getProjectRootDir(),
            'project_hash' => $hash,
            'runner_service' => $runnerSvc,
            'audit_service' => $auditSvc,
            'planned_commands' => $commands,
        ];

        if ($dryRun) {
            return $plan;
        }
        if (!$p3Authorized || $this->executor === null) {
            throw new EnvironmentIncompatibleException(
                "BLOCKED [P3_DEPROVISIONING_REQUIRED]: Deleting Windows services ('{$runnerSvc}', '{$auditSvc}') requires explicit P-3 authorization."
            );
        }

        $results = [];
        foreach ($commands as $cmd) {
            $results[] = ($this->executor)($cmd);
        }
        $plan['results'] = $results;
        return $plan;
    }
}
