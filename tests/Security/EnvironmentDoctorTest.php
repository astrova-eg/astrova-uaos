<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Security;

use UniversalAgentOS\Exceptions\EnvironmentIncompatibleException;
use UniversalAgentOS\Security\Doctor\DevOnlyIsolationCheck;
use UniversalAgentOS\Security\Doctor\EnvironmentSecurityInspector;
use UniversalAgentOS\Security\Doctor\PlatformCompatibilityCheck;
use UniversalAgentOS\Security\Doctor\StorageAndKeyIntegrityCheck;
use UniversalAgentOS\Security\Doctor\WindowsAclAndServiceCheck;
use UniversalAgentOS\Tests\Assert;

/**
 * Negative fault-injection and clean preflight verification for REM-E-03 (agent-os:doctor).
 */
final class EnvironmentDoctorTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_doc_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/governance', 0755, true);
        mkdir($tmp . '/.agent-os/research/index', 0755, true);
        file_put_contents($tmp . '/composer.json', json_encode(['name' => 'acme/laravel-host', 'require-dev' => ['universal-agent-os/agent-os' => '^2.0']]));
        file_put_contents($tmp . '/.gitignore', ".agent-os/\nAGENTS.md\nCLAUDE.md\n");
        file_put_contents($tmp . '/.agent-os/config.json', json_encode(['default_agent' => 'ORCH-001']));

        try {
            $insp = new EnvironmentSecurityInspector();
            $clean = $insp->assertPreflightSafe($tmp, 'cli');
            Assert::assertTrue($clean->healthy, 'Healthy host workspace passes agent-os:doctor preflight');
            Assert::assertTrue(strlen($clean->projectSha256) === 64, 'DoctorReport carries project SHA-256');
            Assert::assertTrue(count($clean->warnings) >= 1, 'Pending P-3 Windows services honestly reported as warning');

            // Runner role fails closed when HD-03 services P-3 are unprovisioned
            Assert::assertThrows(EnvironmentIncompatibleException::class, static fn () => $insp->assertPreflightSafe($tmp, 'runner'), 'Runner role fails closed pending P-3 services');

            // Negative Platform matrix: 32-bit PHP & Linux OS
            $linInsp = new EnvironmentSecurityInspector(new PlatformCompatibilityCheck(osFamily: 'Linux', intSize: 8));
            Assert::assertThrows(EnvironmentIncompatibleException::class, static fn () => $linInsp->assertPreflightSafe($tmp), 'Linux OS rejected fail-closed');
            $x86Insp = new EnvironmentSecurityInspector(new PlatformCompatibilityCheck(osFamily: 'Windows', intSize: 4));
            Assert::assertThrows(EnvironmentIncompatibleException::class, static fn () => $x86Insp->assertPreflightSafe($tmp), '32-bit PHP rejected fail-closed');

            // Negative ACL matrix: Everyone write ACE
            $badAcl = new EnvironmentSecurityInspector(aclCheck: new WindowsAclAndServiceCheck(static fn (): string => "C:\\x Everyone:(OI)(CI)(F)", static fn (): bool => true));
            Assert::assertFalse($badAcl->inspect($tmp)->healthy, 'World-writable Everyone:(F) ACL rejected');

            // Fault injections: legacy key, secret env, research_cache.sqlite, nonces.sqlite, A01, tampered manifest, composer require, bootstrap provider, app import
            $faults = [
                'legacy_key' => static function () use ($tmp): string { file_put_contents($tmp . '/.agent-os/.secrets/gate4-default.key', 'raw-secret'); return $tmp . '/.agent-os/.secrets/gate4-default.key'; },
                'research_cache' => static function () use ($tmp): string { file_put_contents($tmp . '/.agent-os/research/index/research_cache.sqlite', 'x'); return $tmp . '/.agent-os/research/index/research_cache.sqlite'; },
                'nonces_sqlite' => static function () use ($tmp): string { file_put_contents($tmp . '/.agent-os/state/nonces.sqlite', 'x'); return $tmp . '/.agent-os/state/nonces.sqlite'; },
                'tampered_manifest' => static function () use ($tmp): string { file_put_contents($tmp . '/.agent-os/governance/host-baseline-manifest.json', '{"files":{},"signature_b64u":"bad","key_id":"k"}'); return $tmp . '/.agent-os/governance/host-baseline-manifest.json'; },
                'bootstrap_provider' => static function () use ($tmp): string { @mkdir($tmp . '/bootstrap', 0755, true); file_put_contents($tmp . '/bootstrap/providers.php', '<?php return [UniversalAgentOSServiceProvider::class];'); return $tmp . '/bootstrap/providers.php'; },
                'app_import' => static function () use ($tmp): string { @mkdir($tmp . '/app', 0755, true); file_put_contents($tmp . '/app/Bad.php', "<?php use UniversalAgentOS\\Runtime\\Orchestrator;"); return $tmp . '/app/Bad.php'; },
            ];
            foreach ($faults as $name => $inject) {
                $path = $inject();
                Assert::assertFalse($insp->inspect($tmp)->healthy, "Doctor fails closed on injected fault: {$name}");
                @unlink($path);
            }

            file_put_contents($tmp . '/.agent-os/config.json', json_encode(['default_agent' => 'A01']));
            Assert::assertFalse($insp->inspect($tmp)->healthy, 'Doctor blocks default_agent=A01 (HD-04)');
            file_put_contents($tmp . '/.agent-os/config.json', json_encode(['default_agent' => 'ORCH-001']));

            putenv('AGENT_OS_GATE4_SECRET=super_secret_should_never_leak');
            $envReport = $insp->inspect($tmp);
            Assert::assertFalse($envReport->healthy, 'Doctor fails closed when AGENT_OS_GATE4_SECRET env var present');
            Assert::assertFalse(str_contains((string)json_encode($envReport), 'super_secret_should_never_leak'), 'Doctor output never leaks secret env values');
            putenv('AGENT_OS_GATE4_SECRET');

            file_put_contents($tmp . '/composer.json', json_encode(['name' => 'acme/laravel-host', 'require' => ['universal-agent-os/agent-os' => '^2.0']]));
            Assert::assertFalse($insp->inspect($tmp)->healthy, 'Doctor rejects UAOS in composer.json::require');
            file_put_contents($tmp . '/composer.json', json_encode(['name' => 'acme/laravel-host', 'require-dev' => ['universal-agent-os/agent-os' => '^2.0']]));

            // Live CLI doctor --json check on clean UAOS root
            $cliOut = shell_exec('php "' . dirname(__DIR__, 2) . '/bin/agent-os" doctor --json');
            $decoded = is_string($cliOut) ? json_decode($cliOut, true) : null;
            Assert::assertTrue(is_array($decoded) && isset($decoded['healthy'], $decoded['checks']), 'CLI php bin/agent-os doctor --json returns valid JSON report');
        } finally {
            putenv('AGENT_OS_GATE4_SECRET');
            self::rmDir($tmp);
        }
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) { return; }
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $f) {
            $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
        }
        @rmdir($dir);
    }
}
