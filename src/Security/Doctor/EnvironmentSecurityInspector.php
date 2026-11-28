<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Doctor;

use UniversalAgentOS\Contracts\EnvironmentSecurityInspectorInterface;
use UniversalAgentOS\DTO\DoctorReport;
use UniversalAgentOS\Exceptions\EnvironmentIncompatibleException;
use UniversalAgentOS\Runtime\PathResolver;

/**
 * Coordinates deterministic preflight diagnostics across platform, storage/keys, dev-only isolation, and Windows ACLs (REM-E-03).
 */
final class EnvironmentSecurityInspector implements EnvironmentSecurityInspectorInterface
{
    public function __construct(
        private readonly PlatformCompatibilityCheck $platformCheck = new PlatformCompatibilityCheck(),
        private readonly StorageAndKeyIntegrityCheck $storageCheck = new StorageAndKeyIntegrityCheck(),
        private readonly DevOnlyIsolationCheck $isolationCheck = new DevOnlyIsolationCheck(),
        private readonly WindowsAclAndServiceCheck $aclCheck = new WindowsAclAndServiceCheck()
    ) {
    }

    public function inspect(string $projectRoot, string $role = 'cli'): DoctorReport
    {
        $resolver = new PathResolver(projectRootDir: $projectRoot);
        $rawChecks = array_merge(
            $this->platformCheck->evaluate($resolver->getProjectRootDir()),
            $this->storageCheck->evaluate($resolver, $resolver->getProjectRootDir()),
            $this->isolationCheck->evaluate($resolver->getProjectRootDir()),
            $this->aclCheck->evaluate($resolver, $role)
        );

        $checks = [];
        $blocking = [];
        $warnings = [];
        foreach ($rawChecks as $c) {
            $c['message'] = $this->redact((string)($c['message'] ?? ''));
            $checks[] = $c;
            if ((bool)($c['blocking'] ?? false)) {
                $blocking[] = "[{$c['code']}] {$c['id']}: {$c['message']}";
            } elseif (in_array((string)($c['status'] ?? ''), ['WARN', 'PENDING_P3'], true)) {
                $warnings[] = "[{$c['code']}] {$c['id']}: {$c['message']}";
            }
        }

        return new DoctorReport(
            healthy: $blocking === [],
            role: $role,
            projectHash: $resolver->getProjectHash(),
            projectSha256: $resolver->getProjectSha256(),
            checks: $checks,
            blockingErrors: $blocking,
            warnings: $warnings
        );
    }

    public function assertPreflightSafe(string $projectRoot, string $role = 'cli'): DoctorReport
    {
        $report = $this->inspect($projectRoot, $role);
        if (!$report->healthy) {
            $firstCode = EnvironmentIncompatibleException::CODE_ENVIRONMENT_UNCOMPATIBLE;
            foreach ($report->checks as $c) {
                if ((bool)($c['blocking'] ?? false)) {
                    $firstCode = (string)($c['code'] ?? $firstCode);
                    break;
                }
            }
            throw new EnvironmentIncompatibleException("[{$firstCode}] " . implode(' | ', $report->blockingErrors));
        }
        return $report;
    }

    private function redact(string $text): string
    {
        $clean = (string)preg_replace('/-----BEGIN[\s\S]+?PRIVATE KEY-----/', '[REDACTED_PEM]', $text);
        $clean = (string)preg_replace('/\b(?:sk_live_|sk-proj-|ghp_|glpat-|AKIA|AIzaSy)[A-Za-z0-9_-]{10,}\b/', '[REDACTED_SECRET]', $clean);
        return (string)preg_replace('/(AGENT_OS_GATE4_SECRET|CORE_GATE4_HUMAN_SECRET)\s*=\s*\S+/i', '$1=[REDACTED]', $clean);
    }
}
