<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Bootstrap\Registrars;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\EvidenceCollectorInterface;
use UniversalAgentOS\Contracts\LlmProviderInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\ProjectDiscoveryInterface;
use UniversalAgentOS\Contracts\Retrieval\DnsResolverInterface;
use UniversalAgentOS\Contracts\Retrieval\HttpTransferExecutorInterface;
use UniversalAgentOS\Discovery\ProjectDiscoveryEngine;
use UniversalAgentOS\DTO\LlmEndpointConfig;
use UniversalAgentOS\DTO\UaosBootConfig;
use UniversalAgentOS\Llm\HttpLlmProvider;
use UniversalAgentOS\Llm\LlmCredentialLoader;
use UniversalAgentOS\Research\Contracts\DossierRepositoryInterface;
use UniversalAgentOS\Research\Contracts\Gate0ClearanceVerifierInterface;
use UniversalAgentOS\Research\Contracts\ResearchEngineInterface;
use UniversalAgentOS\Research\Engine\Gate0ClearanceVerifier;
use UniversalAgentOS\Research\Engine\ResearchOrchestrator;
use UniversalAgentOS\Research\Repository\ResearchDossierRepository;
use UniversalAgentOS\Research\Retrieval\HttpRetrievalProvider;
use UniversalAgentOS\Research\Retrieval\RestApiRetrievalProvider;
use UniversalAgentOS\Research\Retrieval\RetrievalManager;
use UniversalAgentOS\Research\Retrieval\SecureHttpClient;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeContainer;
use UniversalAgentOS\Runtime\ConfigurationLoader;

/**
 * Registers RDEI dossier persistence, retrieval, Gate 0 verification, discovery, and LLM gateway (REM-B-03).
 */
final class ResearchRegistrar
{
    /** @param array<string, mixed> $options */
    public function register(UaosRuntimeContainer $container, array $options = []): void
    {
        $container->singleton(ProjectDiscoveryInterface::class, static fn (UaosRuntimeContainer $c): object => new ProjectDiscoveryEngine($c->get(PathResolverInterface::class)));
        $container->singleton(DossierRepositoryInterface::class, static fn (UaosRuntimeContainer $c): object => new ResearchDossierRepository($c->get(PathResolverInterface::class)));
        $container->singleton(Gate0ClearanceVerifierInterface::class, static fn (UaosRuntimeContainer $c): object => new Gate0ClearanceVerifier(
            $c->get(DossierRepositoryInterface::class),
            $c->get(PathResolverInterface::class),
            $c->get(EvidenceCollectorInterface::class)
        ));
        $container->singleton(RetrievalManager::class, static fn (): object => new RetrievalManager([new HttpRetrievalProvider(), new RestApiRetrievalProvider()]));
        $container->singleton(ResearchEngineInterface::class, static fn (UaosRuntimeContainer $c): object => new ResearchOrchestrator(
            pathResolver: $c->get(PathResolverInterface::class),
            dossierRepository: $c->get(DossierRepositoryInterface::class),
            clearanceVerifier: $c->get(Gate0ClearanceVerifierInterface::class),
            retrievalManager: $c->get(RetrievalManager::class),
            evidenceCollector: $c->get(EvidenceCollectorInterface::class)
        ));

        $endpoint = ($options['llm_endpoint'] ?? null) instanceof LlmEndpointConfig ? $options['llm_endpoint'] : null;
        if ($endpoint === null) {
            $loader = $container->has(ConfigurationLoader::class)
                ? $container->get(ConfigurationLoader::class)
                : new ConfigurationLoader($container->get(PathResolverInterface::class));
            $rawLlm = $loader->get('llm');
            if (is_array($rawLlm)) {
                $endpoint = LlmEndpointConfig::fromArray($rawLlm);
            }
        }
        if ($endpoint instanceof LlmEndpointConfig) {
            $container->setInstance(LlmEndpointConfig::class, $endpoint);
            $allowPrivate = (bool)($options['llm_allow_private'] ?? false);
            $ports = isset($options['llm_allowed_ports']) && is_array($options['llm_allowed_ports']) ? $options['llm_allowed_ports'] : [80, 443];
            $container->singleton(LlmProviderInterface::class, static function (UaosRuntimeContainer $c) use ($endpoint, $allowPrivate, $ports, $options): object {
                $resolver = $c->get(PathResolverInterface::class);
                $transfer = $options['llm_http_executor'] ?? null;
                $dns = $options['llm_dns_resolver'] ?? null;
                $httpClient = new SecureHttpClient(
                    timeoutSeconds: max(5, (int)ceil($endpoint->requestTimeoutMs / 1000)),
                    allowPrivate: $allowPrivate,
                    allowedPorts: $ports,
                    dnsResolver: $dns instanceof DnsResolverInterface ? $dns : null,
                    transferExecutor: $transfer instanceof HttpTransferExecutorInterface ? $transfer : null
                );
                $bootCfg = $c->has(UaosBootConfig::class) ? $c->get(UaosBootConfig::class) : null;
                $roleName = $bootCfg instanceof UaosBootConfig ? $bootCfg->role : 'runner';
                return new HttpLlmProvider(
                    httpClient: $httpClient,
                    endpointConfig: $endpoint,
                    credentialLoader: new LlmCredentialLoader($resolver),
                    auditWriter: $c->get(AuditLogWriterInterface::class),
                    runtimeRole: $roleName
                );
            });
        }
    }
}
