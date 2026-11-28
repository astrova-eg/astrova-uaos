<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit;

use ReflectionClass;
use UniversalAgentOS\Contracts\Adapters\AdapterLifecycleTerminatorInterface;
use UniversalAgentOS\Contracts\Adapters\AgentContextLoaderInterface;
use UniversalAgentOS\Contracts\Adapters\Gate4ApprovalBrokerInterface;
use UniversalAgentOS\Contracts\Audit\AuditOutboxDispatcherInterface;
use UniversalAgentOS\Contracts\Audit\ResultAuditReconcilerInterface;
use UniversalAgentOS\Contracts\Cli\CliCommandHandlerInterface;
use UniversalAgentOS\Contracts\HostCapabilityMap;
use UniversalAgentOS\Contracts\Retrieval\CurlRuntimeProbeInterface;
use UniversalAgentOS\Contracts\Retrieval\DnsResolverInterface;
use UniversalAgentOS\Contracts\Retrieval\HttpTransferExecutorInterface;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies Section 7.2 canonical contract parity, strict isolation, and DTO/exception contracts (REM-B-00).
 */
class ContractsParityTest
{
    public static function run(): void
    {
        $requiredInterfaces = [
            'UniversalAgentOS\Contracts\Security\VerificationKeyProviderInterface',
            'UniversalAgentOS\Contracts\Security\InternalHmacKeyProviderInterface',
            'UniversalAgentOS\Contracts\PathResolverInterface',
            'UniversalAgentOS\Contracts\Win32FsGuardInterface',
            'UniversalAgentOS\Contracts\PathValidatorInterface',
            'UniversalAgentOS\Contracts\NonceStoreInterface',
            'UniversalAgentOS\Contracts\Gate4VerifierInterface',
            'UniversalAgentOS\Contracts\AuditLogWriterInterface',
            'UniversalAgentOS\Contracts\EvidenceCollectorInterface',
            'UniversalAgentOS\Contracts\AuditChainVerifierInterface',
            'UniversalAgentOS\Contracts\AuditTrustAnchorInterface',
            'UniversalAgentOS\Contracts\AuthorityPolicyInterface',
            'UniversalAgentOS\Contracts\SodPolicyInterface',
            'UniversalAgentOS\Contracts\SkillEngineInterface',
            'UniversalAgentOS\Contracts\ExtensionValidatorInterface',
            'UniversalAgentOS\Contracts\GovernanceRuleCheckerInterface',
            'UniversalAgentOS\Contracts\TaskRunRepositoryInterface',
            'UniversalAgentOS\Contracts\CommandPolicyInterface',
            'UniversalAgentOS\Contracts\ProcessRunnerInterface',
            'UniversalAgentOS\Contracts\PreWriteContentGuardInterface',
            'UniversalAgentOS\Contracts\ToolGatewayInterface',
            'UniversalAgentOS\Contracts\GovernedMcpProxyInterface',
            'UniversalAgentOS\Contracts\McpServerInterface',
            'UniversalAgentOS\Contracts\McpClientInterface',
            'UniversalAgentOS\Contracts\EnvironmentSecurityInspectorInterface',
            'UniversalAgentOS\Contracts\LlmDriverAdapterInterface',
            'UniversalAgentOS\Contracts\LlmProviderInterface',
            'UniversalAgentOS\Contracts\ExecutionSessionInterface',
            'UniversalAgentOS\Contracts\AgentExecutorInterface',
            'UniversalAgentOS\Contracts\HandoffCoordinatorInterface',
            'UniversalAgentOS\Contracts\SpecificationCheckerInterface',
            'UniversalAgentOS\Contracts\GateEvaluatorInterface',
            'UniversalAgentOS\Contracts\GateCoordinatorInterface',
            'UniversalAgentOS\Contracts\VerificationRunnerInterface',
            'UniversalAgentOS\Contracts\UaosRuntimeContainerInterface',
            'UniversalAgentOS\Contracts\UaosRuntimeFactoryInterface',
            'UniversalAgentOS\Contracts\WindowsRunnerBridgeInterface',
            'UniversalAgentOS\Contracts\AdapterInterface',
            'UniversalAgentOS\Contracts\ProjectDiscoveryInterface',
            'UniversalAgentOS\Research\Contracts\ResearchEngineInterface',
            'UniversalAgentOS\Research\Contracts\Gate0ClearanceVerifierInterface',
            'UniversalAgentOS\Research\Contracts\DossierRepositoryInterface',
            'UniversalAgentOS\Research\Contracts\SourceRegistryInterface',
            'UniversalAgentOS\Research\Contracts\SourceRepositoryInterface',
            'UniversalAgentOS\Research\Contracts\TrustEvaluatorInterface',
            'UniversalAgentOS\Research\Contracts\RetrievalProviderInterface',
            'UniversalAgentOS\Research\Contracts\FreshnessEvaluatorInterface',
            'UniversalAgentOS\Research\Contracts\DomainIntelligenceInterface',
            'UniversalAgentOS\Research\Contracts\DocumentParserInterface',
            'UniversalAgentOS\Research\Contracts\SourceEligibilityEvaluatorInterface',
            'UniversalAgentOS\Research\Contracts\SourceValidatorInterface',
            'UniversalAgentOS\Research\Contracts\VersionEvaluatorInterface',
            AgentContextLoaderInterface::class,
            Gate4ApprovalBrokerInterface::class,
            AdapterLifecycleTerminatorInterface::class,
            AuditOutboxDispatcherInterface::class,
            ResultAuditReconcilerInterface::class,
            CliCommandHandlerInterface::class,
            DnsResolverInterface::class,
            HttpTransferExecutorInterface::class,
            CurlRuntimeProbeInterface::class,
        ];

        Assert::assertFalse(
            interface_exists('UniversalAgentOS\Contracts\SigningKeyProviderInterface')
            || class_exists('UniversalAgentOS\Contracts\SigningKeyProviderInterface')
            || interface_exists('UniversalAgentOS\Contracts\Security\SigningKeyProviderInterface'),
            'SigningKeyProviderInterface is permanently excluded from contracts'
        );
        Assert::assertFalse(
            interface_exists('UniversalAgentOS\Contracts\PolicyDecisionPoint')
            || class_exists('UniversalAgentOS\Contracts\PolicyDecisionPoint'),
            'PolicyDecisionPoint legacy name is permanently retired'
        );
        Assert::assertTrue(
            class_exists(HostCapabilityMap::class) && (new ReflectionClass(HostCapabilityMap::class))->isReadOnly(),
            'HostCapabilityMap readonly VO exists'
        );

        foreach ($requiredInterfaces as $iface) {
            Assert::assertTrue(interface_exists($iface), "Canonical interface exists: {$iface}");
        }

        $root = dirname(__DIR__, 2);
        foreach (['Contracts', 'DTO', 'Exceptions'] as $sub) {
            $files = self::collectPhpFiles($root . '/src/' . $sub);
            foreach ($files as $file) {
                $src = (string)file_get_contents($file);
                Assert::assertTrue(str_contains($src, 'declare(strict_types=1);'), "strict_types in {$sub}/" . basename($file));
                Assert::assertTrue(self::countLines($src) <= 150, "<= 150 lines in {$sub}/" . basename($file));
                if ($sub === 'Contracts') {
                    Assert::assertFalse(
                        (bool)preg_match('/^\s*use\s+UniversalAgentOS\\\\(Security\\\\(Gate4Verifier|ToolGateway|KeyManager|PathValidator)|Persistence\\\\|Audit\\\\|Governance\\\\|Llm\\\\|Mcp\\\\|Adapters\\\\)/m', $src),
                        "Zero concrete runtime deps in Contracts/" . basename($file)
                    );
                }
            }
        }
    }

    /** @return array<int, string> */
    private static function collectPhpFiles(string $dir): array
    {
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir));
        $files = [];
        foreach ($it as $entry) {
            if ($entry->isFile() && $entry->getExtension() === 'php') {
                $files[] = $entry->getPathname();
            }
        }
        sort($files);
        return $files;
    }

    private static function countLines(string $raw): int
    {
        $n = str_replace(["\r\n", "\r"], "\n", $raw);
        if (str_ends_with($n, "\n")) {
            $n = substr($n, 0, -1);
        }
        return $n === '' ? 0 : substr_count($n, "\n") + 1;
    }
}
