<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Runtime\Bootstrap;

use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\Contracts\GateCoordinatorInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\Exceptions\EnvironmentIncompatibleException;
use UniversalAgentOS\Exceptions\KeyConfigurationException;
use UniversalAgentOS\Runtime\Bootstrap\RuntimeRoleMode;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeContainer;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeFactory;
use UniversalAgentOS\Runtime\Orchestrator;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies role-scoped UaosRuntimeFactory DI boundaries, 64-bit checks, and zero SigningKeyProvider bindings (REM-B-03).
 */
final class UaosRuntimeFactoryTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_factory_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');

        try {
            $factory = new UaosRuntimeFactory();

            Assert::assertThrows(
                EnvironmentIncompatibleException::class,
                static fn () => $factory->createContainer('cli', $tmp, ['php_int_size_override' => 4]),
                'Rejects 32-bit runtime policy cleanly'
            );
            Assert::assertThrows(
                EnvironmentIncompatibleException::class,
                static fn () => $factory->createContainer('root_admin', $tmp),
                'Rejects unknown role mode'
            );

            $submitter = $factory->createContainer('dev_submitter', $tmp);
            Assert::assertFalse($submitter->has(Orchestrator::class), 'dev_submitter cannot access Orchestrator execution services');

            $auditOnly = $factory->createContainer('audit', $tmp);
            Assert::assertTrue($auditOnly->has(TaskRunRepositoryInterface::class), 'audit role exposes read-only repositories');
            Assert::assertFalse($auditOnly->has(Orchestrator::class), 'audit role cannot resolve Orchestrator execution services');
            $auditOnly->shutdown();

            $anchor = new class implements AuditTrustAnchorInterface {
                public function anchorCheckpoint(AuditAnchorSubmission $s, bool $ss = true): AuditCheckpointReceipt {
                    return new AuditCheckpointReceipt(AuditCheckpointReceipt::VERSION, $s->runId, $s->seq, $s->chainHeadHash, $s->requestId, 'n', 'k', time(), 's', true);
                }
                public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport {
                    return new AnchorConsistencyReport(true, $runId, 1, 'h', 1, 'h', false, true);
                }
            };
            $runner = $factory->createContainer('runner', $tmp, ['trust_anchor' => $anchor]);
            Assert::assertTrue($runner->get(Orchestrator::class) instanceof Orchestrator, 'Runner role composes full Orchestrator');
            Assert::assertTrue($runner->get(GateCoordinatorInterface::class) instanceof GateCoordinatorInterface, 'Runner role wires GateCoordinator');
            $runner->shutdown();

            $container = new UaosRuntimeContainer(RuntimeRoleMode::CLI, $tmp);
            Assert::assertThrows(
                KeyConfigurationException::class,
                static fn () => $container->singleton('UniversalAgentOS\\Contracts\\SigningKeyProviderInterface', static fn () => new \stdClass()),
                'Runtime container refuses SigningKeyProvider binding'
            );
        } finally {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
            @rmdir($tmp);
        }
    }
}
