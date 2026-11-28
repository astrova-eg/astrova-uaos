<?php

declare(strict_types=1);

namespace UniversalAgentOS\Laravel;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\EvidenceCollectorInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\ToolGatewayInterface;
use UniversalAgentOS\Research\Contracts\DossierRepositoryInterface;
use UniversalAgentOS\Research\Contracts\Gate0ClearanceVerifierInterface;
use UniversalAgentOS\Research\Contracts\ResearchEngineInterface;
use UniversalAgentOS\Research\Contracts\SourceRegistryInterface;
use UniversalAgentOS\Research\Contracts\TrustEvaluatorInterface;
use UniversalAgentOS\Research\Engine\Gate0ClearanceVerifier;
use UniversalAgentOS\Research\Engine\ResearchOrchestrator;
use UniversalAgentOS\Research\Intelligence\TrustIntelligenceEngine;
use UniversalAgentOS\Research\Registry\SourceRegistry;
use UniversalAgentOS\Research\Repository\ResearchDossierRepository;
use UniversalAgentOS\Research\Repository\SourceRepository;
use UniversalAgentOS\Research\Retrieval\HttpRetrievalProvider;
use UniversalAgentOS\Research\Retrieval\RestApiRetrievalProvider;
use UniversalAgentOS\Research\Retrieval\RetrievalManager;
use UniversalAgentOS\Runtime\Orchestrator;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\EvidenceCollector;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Gateway\ToolGatewayFactory;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\ToolGateway;

/**
 * Strictly dev-console Laravel ServiceProvider; binds zero services in HTTP or production modes (REM-G-01).
 */
class UniversalAgentOSServiceProvider extends \Illuminate\Support\ServiceProvider
{
    public function register(): void
    {
        if ($this->app === null || !method_exists($this->app, 'singleton') || !(new DevConsoleRegistrar())->shouldActivate($this->app)) {
            return;
        }

        $this->app->singleton(PathResolverInterface::class, function (): PathResolver {
            $basePath = method_exists($this->app, 'basePath') ? $this->app->basePath() : null;
            return new PathResolver(projectRootDir: $basePath);
        });
        $this->app->alias(PathResolverInterface::class, PathResolver::class);
        $this->app->singleton(AuditLogWriterInterface::class, static fn ($app): JsonlAuditLogWriter => new JsonlAuditLogWriter($app->make(PathResolverInterface::class)));
        $this->app->singleton(EvidenceCollectorInterface::class, static fn ($app): EvidenceCollector => new EvidenceCollector($app->make(PathResolverInterface::class), $app->make(AuditLogWriterInterface::class)));
        $this->app->alias(EvidenceCollectorInterface::class, EvidenceCollector::class);
        $this->app->singleton(DossierRepositoryInterface::class, static fn ($app): ResearchDossierRepository => new ResearchDossierRepository($app->make(PathResolverInterface::class)));
        $this->app->alias(DossierRepositoryInterface::class, ResearchDossierRepository::class);
        $this->app->singleton(Gate0ClearanceVerifierInterface::class, static fn ($app): Gate0ClearanceVerifier => new Gate0ClearanceVerifier($app->make(DossierRepositoryInterface::class), $app->make(PathResolverInterface::class), $app->make(EvidenceCollectorInterface::class)));
        $this->app->alias(Gate0ClearanceVerifierInterface::class, Gate0ClearanceVerifier::class);
        $this->app->singleton(RetrievalManager::class, static fn (): RetrievalManager => new RetrievalManager([new HttpRetrievalProvider(), new RestApiRetrievalProvider()]));
        $this->app->singleton(ResearchEngineInterface::class, static fn ($app): ResearchOrchestrator => new ResearchOrchestrator(pathResolver: $app->make(PathResolverInterface::class), dossierRepository: $app->make(DossierRepositoryInterface::class), clearanceVerifier: $app->make(Gate0ClearanceVerifierInterface::class), retrievalManager: $app->make(RetrievalManager::class), evidenceCollector: $app->make(EvidenceCollectorInterface::class)));
        $this->app->alias(ResearchEngineInterface::class, ResearchOrchestrator::class);
        $this->app->singleton(ToolGatewayInterface::class, static function ($app): ToolGateway {
            $r = $app->make(PathResolverInterface::class);
            $v = new PathValidator($r);
            $n = new PersistentNonceStore($r);
            $a = $app->make(AuditLogWriterInterface::class);
            return ToolGatewayFactory::build($r, $v, new Gate4Verifier($r, $n, $v, new PinnedEd25519KeyProvider($r), $a), $a, $n);
        });
        $this->app->alias(ToolGatewayInterface::class, ToolGateway::class);
        $this->app->singleton(Orchestrator::class, static fn ($app): Orchestrator => new Orchestrator(pathResolver: $app->make(PathResolverInterface::class), toolGateway: $app->make(ToolGatewayInterface::class), evidenceCollector: $app->make(EvidenceCollectorInterface::class), researchEngine: $app->make(ResearchEngineInterface::class)));
        $this->app->singleton(TrustEvaluatorInterface::class, static fn (): TrustIntelligenceEngine => new TrustIntelligenceEngine());
        $this->app->alias(TrustEvaluatorInterface::class, TrustIntelligenceEngine::class);
        $this->app->singleton(SourceRegistryInterface::class, static fn ($app): SourceRegistry => new SourceRegistry(new SourceRepository($app->make(PathResolverInterface::class))));
        $this->app->alias(SourceRegistryInterface::class, SourceRegistry::class);
    }

    public function boot(): void
    {
        (new DevConsoleRegistrar())->registerCommands($this, $this->app);
    }
}
