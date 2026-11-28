<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime;

use Throwable;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\ResultRecordingReceipt;
use UniversalAgentOS\DTO\VerificationSuiteSummary;
use UniversalAgentOS\Exceptions\AdapterLifecycleException;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;

/**
 * Deterministic Revision 4.4 Section 11 lifecycle state machine mapper (REM-B-03).
 */
final class StageOutcomeMapper
{
    public const STATE_INIT = 'INIT';
    public const STATE_GATE0_PENDING = 'GATE0_PENDING';
    public const STATE_PLANNING = 'PLANNING';
    public const STATE_EXECUTING = 'EXECUTING';
    public const STATE_AWAITING_GATE4 = 'AWAITING_GATE4';
    public const STATE_VERIFYING = 'VERIFYING';
    public const STATE_CLOSED_VERIFIED = 'CLOSED_VERIFIED';
    public const STATE_BLOCKED = 'BLOCKED';
    public const STATE_INTERRUPTED_CRASH_RECOVERY = 'INTERRUPTED_CRASH_RECOVERY';
    public const STATE_HARD_LOCK = 'HARD_LOCK';
    public const STATE_CANCELLED = 'CANCELLED';

    /** @var array<string, array<int, string>> */
    private const ALLOWED_TRANSITIONS = [
        self::STATE_INIT => [self::STATE_GATE0_PENDING, self::STATE_PLANNING, self::STATE_BLOCKED, self::STATE_HARD_LOCK, self::STATE_CANCELLED],
        self::STATE_GATE0_PENDING => [self::STATE_PLANNING, self::STATE_BLOCKED, self::STATE_HARD_LOCK, self::STATE_CANCELLED],
        self::STATE_PLANNING => [self::STATE_EXECUTING, self::STATE_AWAITING_GATE4, self::STATE_BLOCKED, self::STATE_HARD_LOCK, self::STATE_CANCELLED],
        self::STATE_EXECUTING => [self::STATE_AWAITING_GATE4, self::STATE_VERIFYING, self::STATE_BLOCKED, self::STATE_INTERRUPTED_CRASH_RECOVERY, self::STATE_HARD_LOCK, self::STATE_CANCELLED],
        self::STATE_AWAITING_GATE4 => [self::STATE_EXECUTING, self::STATE_VERIFYING, self::STATE_BLOCKED, self::STATE_HARD_LOCK, self::STATE_CANCELLED],
        self::STATE_VERIFYING => [self::STATE_CLOSED_VERIFIED, self::STATE_BLOCKED, self::STATE_INTERRUPTED_CRASH_RECOVERY, self::STATE_HARD_LOCK, self::STATE_CANCELLED],
        self::STATE_INTERRUPTED_CRASH_RECOVERY => [self::STATE_GATE0_PENDING, self::STATE_AWAITING_GATE4, self::STATE_BLOCKED, self::STATE_HARD_LOCK, self::STATE_CANCELLED],
        self::STATE_BLOCKED => [self::STATE_GATE0_PENDING, self::STATE_AWAITING_GATE4, self::STATE_CANCELLED, self::STATE_HARD_LOCK],
        self::STATE_CANCELLED => [],
        self::STATE_CLOSED_VERIFIED => [],
        self::STATE_HARD_LOCK => [],
    ];

    public function assertTransitionAllowed(string $from, string $to): void
    {
        if ($from === $to) {
            return;
        }
        if ($from === self::STATE_HARD_LOCK) {
            throw new GovernanceViolationException("HARD_LOCK is terminal; cannot transition run to '{$to}'.");
        }
        $allowed = self::ALLOWED_TRANSITIONS[$from] ?? [];
        if (!in_array($to, $allowed, true)) {
            throw new GovernanceViolationException("Illegal Section 11 state transition '{$from}' -> '{$to}'.");
        }
    }

    public function nextState(string $currentState, mixed $outcome): string
    {
        if ($outcome instanceof PersistenceCorruptionException || $outcome instanceof AuditTamperException) {
            return self::STATE_HARD_LOCK;
        }
        if ($outcome instanceof AdapterLifecycleException) {
            return self::STATE_CANCELLED;
        }
        if ($outcome instanceof Throwable) {
            return str_contains(strtoupper($outcome->getMessage()), 'HARD_LOCK') ? self::STATE_HARD_LOCK : self::STATE_BLOCKED;
        }
        if ($outcome instanceof GateCertificate) {
            if ($outcome->failureCode === 'HARD_LOCK') {
                return self::STATE_HARD_LOCK;
            }
            if ($outcome->gateIndex === 4 && !$outcome->isPassed() && in_array($outcome->failureCode, ['GATE4_TOKEN_MISSING', 'AWAITING_GATE4'], true)) {
                return self::STATE_AWAITING_GATE4;
            }
            if (!$outcome->isPassed()) {
                return self::STATE_BLOCKED;
            }
            return match ($outcome->gateIndex) {
                0 => self::STATE_PLANNING,
                1, 2, 3 => self::STATE_EXECUTING,
                4 => self::STATE_VERIFYING,
                5 => self::STATE_CLOSED_VERIFIED,
                default => self::STATE_BLOCKED,
            };
        }
        if ($outcome instanceof VerificationSuiteSummary) {
            return $outcome->allPassed ? self::STATE_CLOSED_VERIFIED : self::STATE_BLOCKED;
        }
        if ($outcome instanceof ResultRecordingReceipt) {
            if ($outcome->failureReasonCode === 'IDEMPOTENCY_CONFLICT_DIGEST_MISMATCH' || $outcome->failureReasonCode === 'DEAD_LETTER_HARD_LOCK') {
                return self::STATE_HARD_LOCK;
            }
            return $outcome->isFullyAudited() ? self::STATE_CLOSED_VERIFIED : self::STATE_BLOCKED;
        }
        return self::STATE_BLOCKED;
    }
}
