<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit;

use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Gateway\ToolGatewayFactory;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Tests\Assert;

class ToolGatewayTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_tg_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{"name":"universal-agent-os/test"}');
        file_put_contents($tmp . '/.agent-os/.secrets/public/trusted-keys.json', '{"keys":[]}');
        try {
            $resolver = new PathResolver(projectRootDir: $tmp, programDataBaseDir: $tmp . '/pd');
            $validator = new PathValidator($resolver);
            $gateway = ToolGatewayFactory::build($resolver, $validator);

            $content = $gateway->readFile('composer.json', agentId: 'LCOR-001', runId: 'RUN-TG');
            Assert::assertStringContains('universal-agent-os', $content, 'ToolGateway reads valid project file');

            Assert::assertTrue($gateway->isDangerousCommand('rm -rf /'), 'rm -rf detected as dangerous');
            Assert::assertTrue($gateway->isDangerousCommand('DROP TABLE users;'), 'DROP TABLE detected as dangerous');
            Assert::assertTrue($gateway->isDangerousCommand('git push origin main --force'), 'git push --force detected');

            Assert::assertThrows(GovernanceViolationException::class, static function () use ($gateway): void {
                $gateway->executeShell('rm -rf /var/www', agentId: 'LCOR-001', runId: 'RUN-TG');
            }, 'Executing dangerous command throws GovernanceViolationException');

            $safeResult = $gateway->executeShell('php -v', agentId: 'LCOR-001', runId: 'RUN-TG');
            Assert::assertEquals(0, $safeResult['exit_code'], 'Safe command exits with code 0');
            Assert::assertStringContains('PHP', $safeResult['stdout'], 'Safe command stdout contains PHP banner');
        } finally {
            self::rmDir($tmp);
        }
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) return;
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
        @rmdir($dir);
    }
}
