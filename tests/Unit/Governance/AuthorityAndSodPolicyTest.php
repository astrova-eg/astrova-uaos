<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Governance;

use UniversalAgentOS\Audit\AuditChainVerifier;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Exceptions\SodViolationException;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Governance\Authority\AuthorityMatrixLoader;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Governance\SoD\SodPolicyValidator;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Tests\Assert;

/**
 * Exhaustive Authority PDP (REM-C-01) and 8-rule SoD (REM-C-02) verification suite.
 */
final class AuthorityAndSodPolicyTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_c12_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        try {
            $resolver = new PathResolver(projectRootDir: $tmp);
            $audit = new JsonlAuditLogWriter($resolver);
            $loader = new AuthorityMatrixLoader($resolver);
            $index = new AgentRoleIndex($resolver, $loader);
            Assert::assertEquals(112, $index->count(), 'AgentRoleIndex loads all 112 canonical agents');

            $pdp = new AuthorityPolicyValidator($resolver, $audit, $loader, $index);
            $sod = new SodPolicyValidator($resolver, $audit, null, $index);

            // 1. Default-deny unknown ID "A01", Dept M auditor write, Tier 3 gate clearance, ORCH-001 HD-04 write denial
            Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $pdp->authorize('A01', 'orchestrate', [], 'RUN-C1'), 'Unknown agent A01 denied');
            Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $pdp->authorizeTool('AUD-002', 'writeFile', 'RUN-C1'), 'Dept M auditor denied writeFile');
            Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $pdp->authorize('LCOR-001', 'grant_gate_clearance', [], 'RUN-C1'), 'Tier 3 denied grant_gate_clearance');
            Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $pdp->authorizeTool('ORCH-001', 'writeFile', 'RUN-C1'), 'HD-04 ORCH-001 denied writeFile');
            Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $pdp->authorize('LCOR-001', 'unlisted_magic_action', [], 'RUN-C1'), 'Unmapped action default-denied');

            // 2. Positive checks: ORCH-001 orchestrate, LCOR-001 writePath, AUD-002 audit
            Assert::assertTrue($pdp->authorize('ORCH-001', 'orchestrate', [], 'RUN-C1')->allowed, 'ORCH-001 allowed to orchestrate');
            Assert::assertTrue($pdp->authorizePath('LCOR-001', 'app/Services/OrderService.php', 'write', 'RUN-C1')->allowed, 'LCOR-001 allowed to write code path');
            Assert::assertTrue($pdp->authorize('AUD-002', 'audit_deliverables', [], 'RUN-C1')->allowed, 'AUD-002 allowed to audit deliverables');

            // 3. Audit trail for RUN-C1 holds valid hash chain with AUTHORITY_DECISION entries
            $chain = (new AuditChainVerifier($resolver))->verifyRunLog('RUN-C1');
            Assert::assertTrue($chain->valid && $chain->highestLocalSeq >= 7, 'Every allow/deny decision audited in hash-chained log');

            // 4. All 8 SoD matrix conflict rules + same-identity self-approval denial + positive AUD-* verification
            $conflictPairs = [
                ['ARCH-001', 'LARCH-001', 'AUD-001'],
                ['LCOR-001', 'BE-001', 'AUD-002'],
                ['SEC-001', 'CRYP-001', 'AUD-003'],
                ['DB-001', 'DATA-001', 'AUD-004'],
                ['UI-001', 'VUE-001', 'AUD-005'],
                ['API-001', 'APIS-001', 'AUD-006'],
                ['QA-001', 'TDD-001', 'AUD-007'],
                ['DOPS-001', 'REL-001', 'AUD-008'],
            ];
            foreach ($conflictPairs as $idx => [$producer, $peerSameDomain, $auditor]) {
                $pId = $index->findAgent($producer) !== null ? $producer : $peerSameDomain;
                $audId = $auditor;
                $runId = "RUN-SOD-{$idx}";
                Assert::assertThrows(
                    SodViolationException::class,
                    static fn () => $sod->assertAllowed("T-{$idx}", $runId, $pId, 'audit_deliverables', ['write_code' => $pId]),
                    "Rule #{$idx}: same actor {$pId} blocked from self-audit"
                );
                if ($index->findAgent($peerSameDomain) !== null && $peerSameDomain !== $pId) {
                    Assert::assertThrows(
                        SodViolationException::class,
                        static fn () => $sod->assertAllowed("T-{$idx}", $runId, $peerSameDomain, 'audit_deliverables', ['write_code' => $pId]),
                        "Rule #{$idx}: same-domain peer {$peerSameDomain} blocked from approving {$pId}"
                    );
                }
                $sod->recordParticipation("T-{$idx}", $runId, $pId, 'write_code');
                $sod->assertAllowed("T-{$idx}", $runId, $audId, 'audit_deliverables');
                $sodCheck = (new AuditChainVerifier($resolver))->verifyRunLog($runId);
                Assert::assertTrue($sodCheck->valid, "SoD audit chain valid for rule #{$idx}");
            }
        } finally {
            self::rmDir($tmp);
        }
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) return;
        foreach (scandir($dir) ?: [] as $i) {
            if ($i === '.' || $i === '..') continue;
            $p = $dir . DIRECTORY_SEPARATOR . $i;
            is_dir($p) ? self::rmDir($p) : (@chmod($p, 0666) && @unlink($p));
        }
        @rmdir($dir);
    }
}
