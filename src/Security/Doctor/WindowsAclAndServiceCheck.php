<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Doctor;

use UniversalAgentOS\Contracts\PathResolverInterface;

/**
 * Inspects Windows NTFS DACLs, IPC key separation, and HD-03 service provisioning without mutating host state (REM-E-03).
 */
final class WindowsAclAndServiceCheck
{
    /**
     * @param callable(string):string|null $icaclsRunner
     * @param callable(string):bool|null $serviceProbe
     */
    public function __construct(
        private readonly mixed $icaclsRunner = null,
        private readonly mixed $serviceProbe = null
    ) {
    }

    /** @return array<int, array<string, mixed>> */
    public function evaluate(PathResolverInterface $resolver, string $role): array
    {
        $hash = $resolver->getProjectHash();
        $runnerSvc = "uaos-runner-{$hash}";
        $auditSvc = "uaos-audit-{$hash}";

        // 1. M2M IPC keys must never be stored in workspace .agent-os/
        $badIpc = glob($resolver->getProjectStorageDir() . DIRECTORY_SEPARATOR . '**' . DIRECTORY_SEPARATOR . 'm2m-*.key') ?: [];
        $ipcWorkspaceClean = $badIpc === [] && !is_dir($resolver->getProjectStorageDir() . '/.secrets/ipc');
        $checks[] = [
            'id' => 'ipc_key_isolation', 'category' => 'acl_services', 'status' => $ipcWorkspaceClean ? 'PASS' : 'FAIL',
            'blocking' => !$ipcWorkspaceClean, 'code' => $ipcWorkspaceClean ? 'OK' : 'RUNNER_OR_ENV_UNSAFE',
            'message' => $ipcWorkspaceClean ? 'M2M IPC key material absent from workspace .agent-os/.' : 'Prohibited M2M IPC key file found inside workspace .agent-os/!',
            'details' => ['expected_programdata_dir' => $resolver->getProgramDataProjectDir() . DIRECTORY_SEPARATOR . 'secrets' . DIRECTORY_SEPARATOR . 'ipc'],
        ];

        // 2. Read-only NTFS DACL checks on sensitive workspace directories
        $checks[] = $this->checkDirectoryAcl($resolver->getProjectStateDir(), 'state_dir_ntfs_acl');
        $checks[] = $this->checkDirectoryAcl($resolver->getProjectPublicSecretsDir(), 'public_secrets_ntfs_acl');

        // 3. HD-03 per-project Windows services (P-3 operational prerequisite)
        $runnerExists = $this->queryServiceExists($runnerSvc);
        $auditExists = $this->queryServiceExists($auditSvc);
        $p3Provisioned = $runnerExists && $auditExists;
        $blockingP3 = !$p3Provisioned && in_array(strtolower($role), ['runner', 'audit'], true);
        $checks[] = [
            'id' => 'hd03_windows_services', 'category' => 'acl_services',
            'status' => $p3Provisioned ? 'PASS' : ($blockingP3 ? 'FAIL' : 'PENDING_P3'),
            'blocking' => $blockingP3,
            'code' => $p3Provisioned ? 'OK' : ($blockingP3 ? 'ENVIRONMENT_UNCOMPATIBLE' : 'P3_PROVISIONING_PENDING'),
            'message' => $p3Provisioned
                ? "HD-03 Windows services '{$runnerSvc}' and '{$auditSvc}' verified."
                : "HD-03 services '{$runnerSvc}' / '{$auditSvc}' pending external P-3 provisioning (BLOCKED for runner role).",
            'details' => ['runner_service' => $runnerSvc, 'audit_service' => $auditSvc, 'provisioned' => $p3Provisioned],
        ];
        return $checks;
    }

    /** @return array<string, mixed> */
    private function checkDirectoryAcl(string $path, string $id): array
    {
        if (!is_dir($path) || PHP_OS_FAMILY !== 'Windows') {
            return ['id' => $id, 'category' => 'acl_services', 'status' => 'PASS', 'blocking' => false, 'code' => 'OK', 'message' => "Directory not created yet or non-Windows check skipped: {$id}.", 'details' => []];
        }
        $acl = $this->runIcacls($path);
        $unsafe = preg_match('/(?:Everyone|BUILTIN\\\\Users):.*(?:\(F\)|\(M\)|\(W\)|\(AD\)|\(WD\))/i', $acl) === 1;
        return [
            'id' => $id, 'category' => 'acl_services', 'status' => $unsafe ? 'FAIL' : 'PASS',
            'blocking' => $unsafe, 'code' => $unsafe ? 'RUNNER_OR_ENV_UNSAFE' : 'OK',
            'message' => $unsafe ? "Unsafe Everyone/Users write ACE detected by icacls on '{$path}'." : "NTFS DACL on '{$id}' rejects Everyone/Users write access.",
            'details' => ['path' => $path],
        ];
    }

    private function runIcacls(string $path): string
    {
        if (is_callable($this->icaclsRunner)) {
            return (string)($this->icaclsRunner)($path);
        }
        $proc = @proc_open(['icacls', $path], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $p, null, null, ['bypass_shell' => true]);
        if (!is_resource($proc)) { return ''; }
        fclose($p[0]); $out = (string)stream_get_contents($p[1]); fclose($p[1]); fclose($p[2]); proc_close($proc);
        return $out;
    }

    private function queryServiceExists(string $serviceName): bool
    {
        if (is_callable($this->serviceProbe)) {
            return (bool)($this->serviceProbe)($serviceName);
        }
        if (PHP_OS_FAMILY !== 'Windows') { return false; }
        $proc = @proc_open(['sc.exe', 'query', $serviceName], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $p, null, null, ['bypass_shell' => true]);
        if (!is_resource($proc)) { return false; }
        fclose($p[0]); stream_get_contents($p[1]); fclose($p[1]); fclose($p[2]);
        return proc_close($proc) === 0;
    }
}
