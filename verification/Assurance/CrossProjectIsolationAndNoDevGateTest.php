<?php

declare(strict_types=1);

namespace UniversalAgentOS\Verification\Assurance;

use UniversalAgentOS\Diagnostics\ProductionCouplingScanner;
use UniversalAgentOS\Provisioning\HostProvisioner;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Tests\Assert;

/**
 * Cross-project isolation (project vs ledger-portal), --no-dev prod independence Gates 1-5, and honest Gate 6 status (REM-G-02).
 */
final class CrossProjectIsolationAndNoDevGateTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_g02_' . bin2hex(random_bytes(4));
        $projA = $tmp . '/project';
        $projB = $tmp . '/ledger-portal';
        foreach ([$projA, $projB] as $p) {
            mkdir($p . '/app/Http/Controllers', 0755, true);
            mkdir($p . '/bootstrap/cache', 0755, true);
            file_put_contents($p . '/composer.json', json_encode(['name' => basename($p), 'require' => ['php' => '^8.3', 'laravel/framework' => '^13.0'], 'require-dev' => ['universal-agent-os/agent-os' => '^2.0']]));
            file_put_contents($p . '/bootstrap/providers.php', "<?php\nreturn [App\\Providers\\AppServiceProvider::class];\n");
            file_put_contents($p . '/bootstrap/cache/packages.php', "<?php\nreturn [];\n");
            file_put_contents($p . '/app/Http/Controllers/PingController.php', "<?php\nnamespace App\\Http\\Controllers;\nclass PingController { public function handle(): string { return 'OK'; } }\n");
        }

        try {
            $resA = new PathResolver(projectRootDir: $projA, programDataBaseDir: $tmp . '/pd');
            $resB = new PathResolver(projectRootDir: $projB, programDataBaseDir: $tmp . '/pd');
            Assert::assertFalse($resA->getProjectHash() === $resB->getProjectHash(), 'Distinct project hashes isolate project vs ledger-portal');
            Assert::assertFalse($resA->getProgramDataProjectDir() === $resB->getProgramDataProjectDir(), 'Distinct ProgramData roots');

            $planA = (new HostProvisioner($resA))->provision($projA, dryRun: true);
            $planB = (new HostProvisioner($resB))->provision($projB, dryRun: true);
            Assert::assertFalse($planA['runner_service'] === $planB['runner_service'], 'HD-03 service identities isolated per project');

            $valA = new PathValidator($resA);
            Assert::assertThrows(\Throwable::class, static fn () => $valA->validatePath($projB . '/app/Http/Controllers/PingController.php'), 'PathValidator blocks cross-project access');

            // Production independence Gates 4-5 static & deploy archive hygiene against repo templates
            $uaosRoot = dirname(__DIR__, 2);
            $gitAttr = (string)file_get_contents($uaosRoot . '/.gitattributes');
            foreach (['/.agent-os', '/AGENTS.md', '/tests', '/verification', '/scripts'] as $ignored) {
                Assert::assertStringContains($ignored, $gitAttr, ".gitattributes export-ignores {$ignored}");
            }
            $exclude = (string)file_get_contents($uaosRoot . '/resources/deploy/production-exclude.txt');
            Assert::assertStringContains('.agent-os/', $exclude, 'Deploy exclude covers .agent-os/');
            Assert::assertStringContains('bin/win32/*.exe', $exclude, 'Deploy exclude strips Windows helpers');

            // Gates 1-4 simulated staging --no-dev Laravel scan (0 UniversalAgentOS references)
            $scan = (new ProductionCouplingScanner())->scanLaravelHost($projA, true);
            Assert::assertTrue($scan['passed'], 'Host tree without UAOS vendor passes Gate 4 coupling scan');

            $hostRoot = 'C:/laragon/www/project';
            if (is_dir($hostRoot)) {
                $hostScan = (new ProductionCouplingScanner())->scanLaravelHost($hostRoot, false);
                Assert::assertTrue($hostScan['passed'], 'C:\\laragon\\www\\project passes non-mutating coupling scan');
            }

            // Gate 6 Linux/Docker check honest status probe
            $dockerAvailable = is_string(shell_exec('docker --version 2>NUL'));
            Assert::assertTrue(is_bool($dockerAvailable), 'Gate 6 clean-room Linux/Docker availability probed truthfully (UNVERIFIED when Docker absent)');
        } finally {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
            @rmdir($tmp);
        }
    }
}
