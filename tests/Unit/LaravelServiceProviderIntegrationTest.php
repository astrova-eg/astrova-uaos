<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit;

use UniversalAgentOS\Exceptions\LaravelIntegrationException;
use UniversalAgentOS\Runtime\Bootstrap\LaravelPresenceGuard;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies real Laravel ServiceProvider bindings and composition root wiring without stub aliases.
 */
class LaravelServiceProviderIntegrationTest
{
    public static function run(): void
    {
        Assert::assertThrows(
            LaravelIntegrationException::class,
            static fn () => LaravelPresenceGuard::assertAvailable('service_provider'),
            'Standalone PHP refuses fake Laravel ServiceProvider stubbing'
        );

        $uaosRoot = str_replace('\\', '/', dirname(__DIR__, 2));
        $laravelAutoload = getenv('UAOS_LARAVEL_VENDOR_AUTOLOAD') ?: 'C:/laragon/www/project/vendor/autoload.php';
        Assert::assertTrue(file_exists($laravelAutoload), "Real Laravel autoload required at {$laravelAutoload}");

        $childCode = <<<'PHP'
require '__LARAVEL_AUTOLOAD__';
require '__UAOS_ROOT__/vendor/autoload.php';

use UniversalAgentOS\Contracts\EvidenceCollectorInterface;
use UniversalAgentOS\Contracts\ToolGatewayInterface;
use UniversalAgentOS\Laravel\UniversalAgentOSServiceProvider;
use UniversalAgentOS\Research\Contracts\DossierRepositoryInterface;
use UniversalAgentOS\Research\Contracts\Gate0ClearanceVerifierInterface;
use UniversalAgentOS\Research\Contracts\ResearchEngineInterface;
use UniversalAgentOS\Research\Engine\Gate0ClearanceVerifier;
use UniversalAgentOS\Research\Engine\ResearchOrchestrator;
use UniversalAgentOS\Research\Repository\ResearchDossierRepository;
use UniversalAgentOS\Research\Retrieval\RetrievalManager;
use UniversalAgentOS\Runtime\Orchestrator;
use UniversalAgentOS\Security\EvidenceCollector;
use UniversalAgentOS\Security\ToolGateway;
use UniversalAgentOS\Tests\Assert;

$tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_sp_int_' . bin2hex(random_bytes(4));
mkdir($tmpDir . '/.agent-os/state', 0755, true);
file_put_contents($tmpDir . '/composer.json', '{}');
try {
    $container = new class($tmpDir) {
        private array $bindings = [];
        private array $instances = [];
        private array $aliases = [];
        public function __construct(private string $root) {}
        public function singleton(string $abstract, callable $concrete): void { $this->bindings[$abstract] = $concrete; }
        public function alias(string $abstract, string $alias): void { $this->aliases[$alias] = $abstract; }
        public function has(string $abstract): bool { $t = $this->aliases[$abstract] ?? $abstract; return isset($this->bindings[$t]) || isset($this->instances[$t]); }
        public function basePath(): string { return $this->root; }
        public function make(string $abstract): mixed {
            $t = $this->aliases[$abstract] ?? $abstract;
            return $this->instances[$t] ??= isset($this->bindings[$t]) ? ($this->bindings[$t])($this) : throw new \RuntimeException("Unbound: {$t}");
        }
    };

    $provider = new UniversalAgentOSServiceProvider($container);
    Assert::assertTrue($provider instanceof \Illuminate\Support\ServiceProvider, 'Extends real Illuminate Support ServiceProvider');
    $provider->register();

    Assert::assertTrue($container->make(EvidenceCollectorInterface::class) instanceof EvidenceCollector, 'Resolves EvidenceCollector');
    Assert::assertTrue($container->make(DossierRepositoryInterface::class) instanceof ResearchDossierRepository, 'Resolves ResearchDossierRepository');
    Assert::assertTrue($container->make(Gate0ClearanceVerifierInterface::class) instanceof Gate0ClearanceVerifier, 'Resolves Gate0ClearanceVerifier');
    Assert::assertTrue($container->make(RetrievalManager::class) instanceof RetrievalManager, 'Resolves RetrievalManager');
    Assert::assertTrue($container->make(ResearchEngineInterface::class) instanceof ResearchOrchestrator, 'Resolves ResearchOrchestrator');
    Assert::assertTrue($container->make(ToolGatewayInterface::class) instanceof ToolGateway, 'Resolves ToolGateway');
    $orchestrator = $container->make(Orchestrator::class);
    Assert::assertTrue($orchestrator instanceof Orchestrator, 'Resolves Orchestrator');

    $l0Plan = $orchestrator->planTask(new \UniversalAgentOS\Runtime\TaskEnvelope('TASK-CONTAINER-L0', 'Fix typo in comment', null, 1));
    Assert::assertFalse($l0Plan['gate_0_blocked'], 'L0 exempt');
    $l2Plan = $orchestrator->planTask(new \UniversalAgentOS\Runtime\TaskEnvelope('TASK-CONTAINER-BLOCKED', 'Architect cache invalidation', null, 2));
    Assert::assertTrue($l2Plan['gate_0_blocked'] && $l2Plan['research_dossier'] !== null, 'L2 blocks without evidence');
    echo 'SP_REAL_LARAVEL_OK';
} finally {
    $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmpDir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
    @rmdir($tmpDir);
}
PHP;
        $code = str_replace(['__LARAVEL_AUTOLOAD__', '__UAOS_ROOT__'], [str_replace('\\', '/', $laravelAutoload), $uaosRoot], $childCode);
        $proc = proc_open([PHP_BINARY, '-r', $code], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $uaosRoot, null, ['bypass_shell' => true]);
        $out = is_resource($proc) ? trim((string)stream_get_contents($pipes[1])) : '';
        $err = is_resource($proc) ? trim((string)stream_get_contents($pipes[2])) : '';
        $exit = is_resource($proc) ? proc_close($proc) : 1;
        Assert::assertEquals(0, $exit, "Real Laravel ServiceProvider subprocess exited non-zero: {$err}");
        Assert::assertStringContains('SP_REAL_LARAVEL_OK', $out, "Real Laravel ServiceProvider integration failed: {$out} {$err}");
    }
}
