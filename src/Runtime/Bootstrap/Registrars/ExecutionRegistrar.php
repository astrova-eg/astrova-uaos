<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Bootstrap\Registrars;

use PDO;
use UniversalAgentOS\Adapters\Context\AgentContextLoader;
use UniversalAgentOS\Adapters\Governance\OutOfBandGate4Broker;
use UniversalAgentOS\Adapters\Lifecycle\AdapterLifecycleTerminator;
use UniversalAgentOS\Adapters\Persistence\OutboxResultRecorder;
use UniversalAgentOS\Contracts\Adapters\AdapterLifecycleTerminatorInterface;
use UniversalAgentOS\Contracts\Adapters\AgentContextLoaderInterface;
use UniversalAgentOS\Contracts\Adapters\Gate4ApprovalBrokerInterface;
use UniversalAgentOS\Contracts\AgentExecutorInterface;
use UniversalAgentOS\Contracts\Audit\AuditOutboxDispatcherInterface;
use UniversalAgentOS\Contracts\Audit\ResultAuditReconcilerInterface;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\EvidenceCollectorInterface;
use UniversalAgentOS\Contracts\Gate4VerifierInterface;
use UniversalAgentOS\Contracts\GateCoordinatorInterface;
use UniversalAgentOS\Contracts\HandoffCoordinatorInterface;
use UniversalAgentOS\Contracts\LlmProviderInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\ProcessRunnerInterface;
use UniversalAgentOS\Contracts\SkillEngineInterface;
use UniversalAgentOS\Contracts\SodPolicyInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\Contracts\ToolGatewayInterface;
use UniversalAgentOS\Contracts\VerificationRunnerInterface;
use UniversalAgentOS\DTO\LlmEndpointConfig;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Research\Contracts\ResearchEngineInterface;
use UniversalAgentOS\Runtime\Bootstrap\RuntimeRoleMode;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeContainer;
use UniversalAgentOS\Runtime\Execution\AgentExecutor;
use UniversalAgentOS\Runtime\Execution\AgentToolDispatcher;
use UniversalAgentOS\Runtime\Execution\ExecutionSessionFactory;
use UniversalAgentOS\Runtime\Handoff\HandoffCoordinator;
use UniversalAgentOS\Runtime\Handoff\HandoffRepository;
use UniversalAgentOS\Runtime\Orchestrator;
use UniversalAgentOS\Runtime\PromptBuilder;
use UniversalAgentOS\Runtime\ReviewRouter;
use UniversalAgentOS\Runtime\RunStateRepository;
use UniversalAgentOS\Runtime\SkillEngine;
use UniversalAgentOS\Runtime\StageOutcomeMapper;
use UniversalAgentOS\Runtime\TaskExecutionPlanner;

/**
 * Registers execution, delegation, outbox persistence, lifecycle termination, and Orchestrator ONLY for CLI/RUNNER (REM-B-03).
 */
final class ExecutionRegistrar
{
    /** @param array<string, mixed> $options */
    public function register(UaosRuntimeContainer $container, RuntimeRoleMode $role, array $options = []): void
    {
        if (!$role->canExecuteOrchestration()) {
            return;
        }

        $container->singleton(SkillEngineInterface::class, static fn (UaosRuntimeContainer $c): object => new SkillEngine($c->get(PathResolverInterface::class), $c->get(AuthorityPolicyInterface::class)));
        $container->singleton(AgentContextLoaderInterface::class, static fn (UaosRuntimeContainer $c): object => new AgentContextLoader($c->get(PathResolverInterface::class), $c->get(AuthorityPolicyInterface::class), $c->get(SkillEngineInterface::class), $c->get(AuditLogWriterInterface::class)));
        $container->singleton(HandoffRepository::class, static fn (UaosRuntimeContainer $c): object => new HandoffRepository($c->get(TaskRunRepositoryInterface::class), $c->get(PDO::class)));
        $container->singleton(HandoffCoordinatorInterface::class, static fn (UaosRuntimeContainer $c): object => new HandoffCoordinator($c->get(HandoffRepository::class), $c->get(SodPolicyInterface::class), $c->get(AuditLogWriterInterface::class)));
        $container->singleton(ReviewRouter::class, static fn (UaosRuntimeContainer $c): object => new ReviewRouter($c->get(SodPolicyInterface::class), $c->get(HandoffCoordinatorInterface::class)));
        $container->singleton(ExecutionSessionFactory::class, static fn (UaosRuntimeContainer $c): object => new ExecutionSessionFactory($c->get(TaskRunRepositoryInterface::class), $c->get(AuditLogWriterInterface::class)));
        $container->singleton(Gate4ApprovalBrokerInterface::class, static fn (UaosRuntimeContainer $c): object => new OutOfBandGate4Broker($c->get(Gate4VerifierInterface::class), $c->get(PathResolverInterface::class), $c->get(AuditLogWriterInterface::class)));
        $container->singleton(OutboxResultRecorder::class, static fn (UaosRuntimeContainer $c): object => new OutboxResultRecorder($c->get(PDO::class), $c->get(AuditOutboxDispatcherInterface::class), $c->get(AuditLogWriterInterface::class)));
        $container->singleton(AdapterLifecycleTerminatorInterface::class, static fn (UaosRuntimeContainer $c): object => new AdapterLifecycleTerminator($c->get(TaskRunRepositoryInterface::class), $c->get(AuditLogWriterInterface::class), $c->get(PathResolverInterface::class), null, $c->get(ProcessRunnerInterface::class)));
        $container->singleton(RunStateRepository::class, static fn (UaosRuntimeContainer $c): object => new RunStateRepository($c->get(TaskRunRepositoryInterface::class), $c->get(AuditLogWriterInterface::class)));

        $ep = ($options['llm_endpoint'] ?? null) instanceof LlmEndpointConfig
            ? $options['llm_endpoint']
            : ($container->has(LlmEndpointConfig::class) ? $container->get(LlmEndpointConfig::class) : null);
        if ($container->has(LlmProviderInterface::class) && $ep instanceof LlmEndpointConfig) {
            $container->singleton(AgentExecutorInterface::class, static fn (UaosRuntimeContainer $c): object => new AgentExecutor(
                $c->get(LlmProviderInterface::class),
                $c->get(AgentContextLoaderInterface::class),
                new AgentToolDispatcher($c->get(AuthorityPolicyInterface::class), $c->get(ToolGatewayInterface::class), $c->get(AuditLogWriterInterface::class)),
                $c->get(TaskRunRepositoryInterface::class),
                $c->get(AuditLogWriterInterface::class),
                new PromptBuilder($c->get(PathResolverInterface::class)),
                $c->get(AgentRoleIndex::class),
                $ep
            ));
        }

        $container->singleton(TaskExecutionPlanner::class, static fn (UaosRuntimeContainer $c): object => new TaskExecutionPlanner(
            $c->get(PathResolverInterface::class),
            $c->get(SkillEngineInterface::class),
            $c->get(ResearchEngineInterface::class),
            reviewRouter: $c->get(ReviewRouter::class)
        ));

        $container->singleton(Orchestrator::class, static fn (UaosRuntimeContainer $c): object => new Orchestrator(
            pathResolver: $c->get(PathResolverInterface::class),
            toolGateway: $c->get(ToolGatewayInterface::class),
            evidenceCollector: $c->get(EvidenceCollectorInterface::class),
            skillEngine: $c->get(SkillEngineInterface::class),
            researchEngine: $c->get(ResearchEngineInterface::class),
            gateCoordinator: $c->get(GateCoordinatorInterface::class),
            verificationRunner: $c->get(VerificationRunnerInterface::class),
            agentExecutor: $c->has(AgentExecutorInterface::class) ? $c->get(AgentExecutorInterface::class) : null,
            runStateRepo: $c->get(RunStateRepository::class),
            outboxRecorder: $c->get(OutboxResultRecorder::class),
            reconciler: $c->get(ResultAuditReconcilerInterface::class),
            planner: $c->get(TaskExecutionPlanner::class),
            outcomeMapper: new StageOutcomeMapper(),
            sessionFactory: $c->get(ExecutionSessionFactory::class)
        ));
    }
}
