<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Bootstrap\Registrars;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\Contracts\Audit\ResultAuditReconcilerInterface;
use UniversalAgentOS\Contracts\CommandPolicyInterface;
use UniversalAgentOS\Contracts\Gate4VerifierInterface;
use UniversalAgentOS\Contracts\GateCoordinatorInterface;
use UniversalAgentOS\Contracts\GovernanceRuleCheckerInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\ProcessRunnerInterface;
use UniversalAgentOS\Contracts\SodPolicyInterface;
use UniversalAgentOS\Contracts\SpecificationCheckerInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\Contracts\VerificationRunnerInterface;
use UniversalAgentOS\Governance\Gates\Gate0Evaluator;
use UniversalAgentOS\Governance\Gates\Gate1Evaluator;
use UniversalAgentOS\Governance\Gates\Gate2Evaluator;
use UniversalAgentOS\Governance\Gates\Gate3Evaluator;
use UniversalAgentOS\Governance\Gates\Gate4Evaluator;
use UniversalAgentOS\Governance\Gates\Gate4SignatureVerifier;
use UniversalAgentOS\Governance\Gates\Gate5ClosureEvaluator;
use UniversalAgentOS\Governance\Gates\Gate5EvidenceChecklist;
use UniversalAgentOS\Governance\Gates\GateCoordinator;
use UniversalAgentOS\Research\Contracts\Gate0ClearanceVerifierInterface;
use UniversalAgentOS\Runtime\Bootstrap\RuntimeRoleMode;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeContainer;
use UniversalAgentOS\Security\Command\ProcessRunner;
use UniversalAgentOS\Security\Gateway\ToctouCommitGuard;
use UniversalAgentOS\Validation\GovernanceRuleChecker;
use UniversalAgentOS\Validation\SpecificationChecker;
use UniversalAgentOS\Verification\CategoryCommandResolver;
use UniversalAgentOS\Verification\VerificationOutputParser;
use UniversalAgentOS\Verification\VerificationRunner;
use UniversalAgentOS\Verification\VerificationRunRepository;

/**
 * Registers Gate 0-5 evaluators, governance/specification checkers, and Section 19 VerificationRunner (REM-B-03).
 */
final class GovernanceRegistrar
{
    public function register(UaosRuntimeContainer $container, RuntimeRoleMode $role): void
    {
        $container->singleton(SpecificationCheckerInterface::class, static function (UaosRuntimeContainer $c): object {
            /** @var PathResolverInterface $pr */
            $pr = $c->get(PathResolverInterface::class);
            return new SpecificationChecker($pr->getPackageResourcesDir(), $pr);
        });
        $container->singleton(GovernanceRuleCheckerInterface::class, static function (UaosRuntimeContainer $c): object {
            /** @var PathResolverInterface $pr */
            $pr = $c->get(PathResolverInterface::class);
            return new GovernanceRuleChecker($pr->getProjectRootDir(), $pr);
        });
        $container->singleton(VerificationRunRepository::class, static fn (UaosRuntimeContainer $c): object => new VerificationRunRepository($c->get(TaskRunRepositoryInterface::class)));

        if (!$role->canExecuteOrchestration()) {
            return;
        }

        $container->singleton(ProcessRunnerInterface::class, static fn (UaosRuntimeContainer $c): object => new ProcessRunner($c->get(AuditLogWriterInterface::class)));
        $container->singleton(GateCoordinatorInterface::class, static function (UaosRuntimeContainer $c): object {
            $coord = new GateCoordinator($c->get(TaskRunRepositoryInterface::class));
            $anchor = $c->has(AuditTrustAnchorInterface::class) ? $c->get(AuditTrustAnchorInterface::class) : null;
            $sod = $c->get(SodPolicyInterface::class);
            $coord->registerEvaluator(new Gate0Evaluator($c->get(Gate0ClearanceVerifierInterface::class), $anchor));
            $coord->registerEvaluator(new Gate1Evaluator($c->get(SpecificationCheckerInterface::class), $sod));
            $coord->registerEvaluator(new Gate2Evaluator($c->get(GovernanceRuleCheckerInterface::class), $sod));
            $coord->registerEvaluator(new Gate3Evaluator($sod));
            if ($anchor !== null) {
                $coord->registerEvaluator(new Gate4Evaluator(
                    new Gate4SignatureVerifier($c->get(Gate4VerifierInterface::class)),
                    $anchor,
                    $c->has(ToctouCommitGuard::class) ? $c->get(ToctouCommitGuard::class) : null
                ));
                $coord->registerEvaluator(new Gate5ClosureEvaluator(
                    new Gate5EvidenceChecklist($c->get(VerificationRunRepository::class)),
                    $c->get(GovernanceRuleCheckerInterface::class),
                    $anchor,
                    $sod,
                    $c->has(ResultAuditReconcilerInterface::class) ? $c->get(ResultAuditReconcilerInterface::class) : null
                ));
            }
            return $coord;
        });

        $container->singleton(VerificationRunnerInterface::class, static fn (UaosRuntimeContainer $c): object => new VerificationRunner(
            new CategoryCommandResolver($c->get(CommandPolicyInterface::class)),
            $c->get(ProcessRunnerInterface::class),
            new VerificationOutputParser(),
            $c->get(VerificationRunRepository::class),
            $c->get(GateCoordinatorInterface::class),
            $c->get(AuditLogWriterInterface::class)
        ));
    }
}
