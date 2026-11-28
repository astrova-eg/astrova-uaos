<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Registry;

use InvalidArgumentException;
use UniversalAgentOS\Research\Contracts\SourceEligibilityEvaluatorInterface;
use UniversalAgentOS\Research\Contracts\SourceRegistryInterface;
use UniversalAgentOS\Research\Contracts\SourceRepositoryInterface;
use UniversalAgentOS\Research\Contracts\SourceValidatorInterface;
use UniversalAgentOS\Research\Intelligence\SourceEligibilityEvaluator;
use UniversalAgentOS\Research\Intelligence\TrustIntelligenceEngine;
use UniversalAgentOS\Research\Models\SourceAuditRecord;
use UniversalAgentOS\Research\Models\SourceDefinition;
use UniversalAgentOS\Research\Models\SourceEligibilityDecision;
use UniversalAgentOS\Research\Models\SourceLifecycleState;
use UniversalAgentOS\Research\Models\TrustEvaluationResult;
use UniversalAgentOS\Research\Repository\SourceRepository;
use UniversalAgentOS\Research\Validation\SourceDefinitionValidator;

/**
 * Source Registry managing source validation, lifecycle transitions, eligibility, and audits (<= 150 lines).
 */
class SourceRegistry implements SourceRegistryInterface
{
    private SourceRepositoryInterface $repository;
    private SourceValidatorInterface $validator;
    private SourceEligibilityEvaluatorInterface $eligibilityEvaluator;
    private TrustIntelligenceEngine $trustEngine;

    public function __construct(
        ?SourceRepositoryInterface $repository = null,
        ?SourceValidatorInterface $validator = null,
        ?SourceEligibilityEvaluatorInterface $eligibilityEvaluator = null,
        ?TrustIntelligenceEngine $trustEngine = null
    ) {
        $this->repository = $repository ?? new SourceRepository();
        $this->validator = $validator ?? new SourceDefinitionValidator();
        $this->eligibilityEvaluator = $eligibilityEvaluator ?? new SourceEligibilityEvaluator(validator: $this->validator);
        $this->trustEngine = $trustEngine ?? new TrustIntelligenceEngine();
    }

    public function register(SourceDefinition $source, string $actor = 'system'): SourceEligibilityDecision
    {
        if ($this->repository->has($source->sourceId)) {
            throw new InvalidArgumentException("Source ID conflict: '{$source->sourceId}' is already registered.");
        }
        $this->validator->assertValid($source);
        $this->repository->save($source);
        $state = ($source->status === SourceDefinition::STATUS_DEPRECATED) ? SourceLifecycleState::STATE_DEPRECATED : SourceLifecycleState::STATE_ACTIVE;
        $this->repository->setLifecycleState($source->sourceId, $state);
        $this->audit($source->sourceId, SourceAuditRecord::ACTION_REGISTER, $actor, null, $state, 'Initial registration.', ['authority_tier' => $source->authorityTier, 'domains' => $source->domains]);
        $decision = $this->eligibilityEvaluator->evaluateEligibility($source, ['lifecycle_state' => $state]);
        $this->audit($source->sourceId, SourceAuditRecord::ACTION_ELIGIBILITY_EVALUATION, $actor, null, null, 'Post-registration eligibility check.', $decision->toArray());
        return $decision;
    }

    public function update(SourceDefinition $source, string $actor = 'system', string $reason = ''): SourceEligibilityDecision
    {
        $existing = $this->repository->get($source->sourceId) ?? throw new InvalidArgumentException("Cannot update unregistered source '{$source->sourceId}'.");
        $state = $this->repository->getLifecycleState($source->sourceId);
        if (SourceLifecycleState::isTerminal($state)) {
            throw new InvalidArgumentException("Cannot update source '{$source->sourceId}' in terminal state '{$state}'.");
        }
        $this->validator->assertValid($source);
        $this->repository->save($source);
        $this->audit($source->sourceId, SourceAuditRecord::ACTION_UPDATE, $actor, $state, $state, $reason !== '' ? $reason : 'Source updated.', ['previous_verified_at' => $existing->lastVerifiedAt, 'new_verified_at' => $source->lastVerifiedAt]);
        return $this->eligibilityEvaluator->evaluateEligibility($source, ['lifecycle_state' => $state]);
    }

    public function get(string $sourceId): ?SourceDefinition { return $this->repository->get($sourceId); }
    public function has(string $sourceId): bool { return $this->repository->has($sourceId); }

    public function transitionState(string $sourceId, string $newState, string $reason, string $actor = 'system'): SourceEligibilityDecision
    {
        $source = $this->repository->get($sourceId) ?? throw new InvalidArgumentException("Cannot transition non-existent source '{$sourceId}'.");
        $current = $this->repository->getLifecycleState($sourceId);
        SourceLifecycleState::assertValidTransition($current, $newState);
        $this->repository->setLifecycleState($sourceId, $newState);
        if ($newState === SourceLifecycleState::STATE_DEPRECATED && $source->status !== SourceDefinition::STATUS_DEPRECATED) {
            $data = $source->toArray();
            $data['status'] = SourceDefinition::STATUS_DEPRECATED;
            $source = SourceDefinition::fromArray($data);
            $this->repository->save($source);
        }
        $this->audit($sourceId, SourceAuditRecord::ACTION_TRANSITION, $actor, $current, $newState, $reason, ['timestamp' => gmdate('Y-m-d\TH:i:s\Z')]);
        return $this->eligibilityEvaluator->evaluateEligibility($source, ['lifecycle_state' => $newState]);
    }

    public function evaluateEligibility(string $sourceId, array $context = []): SourceEligibilityDecision
    {
        $source = $this->repository->get($sourceId) ?? throw new InvalidArgumentException("Cannot evaluate non-existent source '{$sourceId}'.");
        $context['lifecycle_state'] = $context['lifecycle_state'] ?? $this->repository->getLifecycleState($sourceId);
        $decision = $this->eligibilityEvaluator->evaluateEligibility($source, $context);
        $this->audit($sourceId, SourceAuditRecord::ACTION_ELIGIBILITY_EVALUATION, (string)($context['actor'] ?? 'system'), null, null, (string)($context['reason'] ?? 'Eligibility evaluation.'), $decision->toArray());
        return $decision;
    }

    public function evaluateTrust(string $sourceId, array $context = []): TrustEvaluationResult
    {
        $source = $this->repository->get($sourceId) ?? throw new InvalidArgumentException("Cannot evaluate trust for non-existent source '{$sourceId}'.");
        $result = $this->trustEngine->evaluateSourceTrust($source, $context);
        $this->audit($sourceId, SourceAuditRecord::ACTION_TRUST_EVALUATION, (string)($context['actor'] ?? 'system'), null, null, 'Trust evaluation executed.', $result->toArray());
        return $result;
    }

    public function find(array $criteria = []): array
    {
        $sources = $this->repository->all($criteria);
        if (!isset($criteria['is_eligible'])) { return $sources; }
        $want = (bool)$criteria['is_eligible'];
        return array_values(array_filter($sources, function (SourceDefinition $src) use ($want): bool {
            $state = $this->repository->getLifecycleState($src->sourceId);
            return $this->eligibilityEvaluator->evaluateEligibility($src, ['lifecycle_state' => $state])->isEligible === $want;
        }));
    }

    public function getAuditHistory(string $sourceId): array { return $this->repository->getAuditHistory($sourceId); }

    /** @param array<string, mixed> $details */
    private function audit(string $sourceId, string $action, string $actor, ?string $from, ?string $to, string $reason, array $details): void
    {
        $this->repository->recordAudit(SourceAuditRecord::create($sourceId, $action, $actor, $from, $to, $reason, $details));
    }
}
