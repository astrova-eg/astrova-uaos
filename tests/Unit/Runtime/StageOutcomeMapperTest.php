<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Runtime;

use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\ResultRecordingReceipt;
use UniversalAgentOS\DTO\ResultRecordingStatus;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;
use UniversalAgentOS\Runtime\StageOutcomeMapper;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies deterministic Revision 4.4 Section 11 state mapping and legal transition enforcement (REM-B-03).
 */
final class StageOutcomeMapperTest
{
    public static function run(): void
    {
        $mapper = new StageOutcomeMapper();

        Assert::assertEquals(StageOutcomeMapper::STATE_PLANNING, $mapper->nextState(StageOutcomeMapper::STATE_GATE0_PENDING, new GateCertificate('C0', 'R', 0, 'PASS', 'h', 't')), 'Gate 0 PASS -> PLANNING');
        Assert::assertEquals(StageOutcomeMapper::STATE_AWAITING_GATE4, $mapper->nextState(StageOutcomeMapper::STATE_EXECUTING, new GateCertificate('C4', 'R', 4, 'FAIL', 'h', 't', [], null, [], 'GATE4_TOKEN_MISSING')), 'Missing Gate 4 token -> AWAITING_GATE4');
        Assert::assertEquals(StageOutcomeMapper::STATE_HARD_LOCK, $mapper->nextState(StageOutcomeMapper::STATE_VERIFYING, new PersistenceCorruptionException('corrupt')), 'Corruption -> HARD_LOCK');
        Assert::assertEquals(StageOutcomeMapper::STATE_HARD_LOCK, $mapper->nextState(StageOutcomeMapper::STATE_VERIFYING, new AuditTamperException('tamper')), 'AuditTamper -> HARD_LOCK');
        Assert::assertEquals(StageOutcomeMapper::STATE_HARD_LOCK, $mapper->nextState(StageOutcomeMapper::STATE_VERIFYING, new ResultRecordingReceipt(ResultRecordingStatus::PERSISTENCE_FAILED, 'R', 'T', 'O', 'k', 'd', failureReasonCode: 'IDEMPOTENCY_CONFLICT_DIGEST_MISMATCH')), 'Digest conflict -> HARD_LOCK');

        $mapper->assertTransitionAllowed(StageOutcomeMapper::STATE_INIT, StageOutcomeMapper::STATE_GATE0_PENDING);
        Assert::assertThrows(
            GovernanceViolationException::class,
            static fn () => $mapper->assertTransitionAllowed(StageOutcomeMapper::STATE_HARD_LOCK, StageOutcomeMapper::STATE_CLOSED_VERIFIED),
            'Cannot clear HARD_LOCK programmatically'
        );
        Assert::assertThrows(
            GovernanceViolationException::class,
            static fn () => $mapper->assertTransitionAllowed(StageOutcomeMapper::STATE_INIT, StageOutcomeMapper::STATE_CLOSED_VERIFIED),
            'Cannot skip gates straight from INIT to CLOSED_VERIFIED'
        );
    }
}
