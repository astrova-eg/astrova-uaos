<?php

declare(strict_types=1);

namespace UniversalAgentOS\Provisioning;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\EnvironmentIncompatibleException;
use UniversalAgentOS\Runtime\PathResolver;

/**
 * Generates deterministic HD-03 Option 1 Windows per-project provisioning plans; blocks OS mutation without P-3 auth (REM-G-01).
 */
final class HostProvisioner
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
    public function provision(string $projectRoot, bool $dryRun = true, bool $p3Authorized = false): array
    {
        $resolver = $this->pathResolver ?? new PathResolver(projectRootDir: $projectRoot);
        $hash = $resolver->getProjectHash();
        $runnerSvc = "uaos-runner-{$hash}";
        $auditSvc = "uaos-audit-{$hash}";
        $progDir = $resolver->getProgramDataProjectDir();
        $agentDir = $resolver->getProjectStorageDir();

        $commands = [
            ['sc.exe', 'query', $runnerSvc],
            ['sc.exe', 'query', $auditSvc],
            ['icacls', $agentDir, '/inheritance:r', '/grant:r', 'SYSTEM:(OI)(CI)(F)'],
            ['icacls', $progDir, '/inheritance:r', '/grant:r', 'SYSTEM:(OI)(CI)(F)'],
        ];

        $plan = [
            'status' => $dryRun ? 'DRY_RUN_PLANNED' : 'EXECUTED',
            'hd03_strategy' => 'Option 1 (per-project isolated services & NTFS DACLs)',
            'project_root' => $resolver->getProjectRootDir(),
            'project_hash' => $hash,
            'runner_service' => $runnerSvc,
            'audit_service' => $auditSvc,
            'program_data_dir' => $progDir,
            'denied_from_runner_read' => ['.env', '.env.*', 'storage/oauth-*.key'],
            'planned_commands' => $commands,
            'p3_required' => !$p3Authorized,
        ];

        if ($dryRun) {
            return $plan;
        }
        if (!$p3Authorized || $this->executor === null) {
            throw new EnvironmentIncompatibleException(
                "BLOCKED [P3_PROVISIONING_REQUIRED]: Creating Windows services ('{$runnerSvc}', '{$auditSvc}') or mutating NTFS ACLs requires explicit P-3 authorization."
            );
        }

        $executed = [];
        foreach ($commands as $cmd) {
            $executed[] = ($this->executor)($cmd);
        }
        $plan['results'] = $executed;
        return $plan;
    }
}
