<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Integration\Governance\Closure;

use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Governance\Closure\Phase1ClosureDossierBuilder;
use UniversalAgentOS\Governance\Closure\WormReconciliationVerifier;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies fail-closed Phase 1 closure trace, WORM parity, and external HUMAN_CHECKPOINT Ed25519 sign-off (REM-G-03).
 */
final class Phase1ClosureWorkflowTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_g03_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');

        try {
            $kp = sodium_crypto_sign_keypair();
            $priv = sodium_crypto_sign_secretkey($kp);
            file_put_contents($tmp . '/.agent-os/.secrets/public/trusted-keys.json', json_encode(['keys' => [['key_id' => 'ed25519-hum-1', 'alg' => 'Ed25519', 'purpose' => 'GATE4_APPROVAL', 'public_key_b64' => base64_encode(sodium_crypto_sign_publickey($kp)), 'status' => 'active']]]));

            $builder = new Phase1ClosureDossierBuilder();
            $mkCrit = static fn (int $n): array => array_map(static fn (int $i): array => ['criterion_id' => "C{$i}", 'status' => 'PASS', 'skipped' => 0, 'failed' => 0, 'evidence_sha256' => hash('sha256', "c{$i}")], range(1, $n));
            $mkItem = static fn (int $n): array => array_map(static fn (int $i): array => ['item_id' => "E{$i}", 'status' => 'PASS', 'skipped' => 0, 'failed' => 0, 'evidence_sha256' => hash('sha256', "e{$i}")], range(1, $n));
            $gates = [];
            for ($g = 1; $g <= 6; $g++) { $gates["gate_{$g}"] = ['status' => 'PASS', 'evidence_sha256' => hash('sha256', "g{$g}")]; }

            // 1. Missing/UNVERIFIED Gate 6 or skipped Section 27 criterion MUST block closure
            $unverifiedGates = $gates;
            $unverifiedGates['gate_6'] = ['status' => 'UNVERIFIED', 'evidence_sha256' => ''];
            Assert::assertThrows(GovernanceViolationException::class, static fn () => $builder->build($mkCrit(12), $mkItem(11), $unverifiedGates), 'Gate 6 UNVERIFIED blocks Phase 1 closure');
            $skippedCrit = $mkCrit(12);
            $skippedCrit[0]['skipped'] = 1;
            Assert::assertThrows(GovernanceViolationException::class, static fn () => $builder->build($skippedCrit, $mkItem(11), $gates), 'Skipped Section 27 criterion blocks closure');

            $dossier = $builder->build($mkCrit(12), $mkItem(11), $gates);
            $hash = (string)$dossier['closure_manifest_sha256'];
            Assert::assertTrue(strlen($hash) === 64, 'Closure manifest SHA-256 generated deterministically');

            // 2. WORM reconciliation blocks tail lag & un-replicated checkpoints
            $unreplicatedAnchor = new class implements AuditTrustAnchorInterface {
                public bool $worm = false;
                public bool $tail = false;
                public function anchorCheckpoint(AuditAnchorSubmission $s, bool $ss = true): AuditCheckpointReceipt {
                    return new AuditCheckpointReceipt(AuditCheckpointReceipt::VERSION, $s->runId, $s->seq, $s->chainHeadHash, $s->requestId, 'n', 'k', time(), 's', $this->worm);
                }
                public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport {
                    return new AnchorConsistencyReport(true, $runId, 2, 'h', $this->tail ? 1 : 2, 'h', $this->tail, $this->worm);
                }
            };
            $wormVerifier = new WormReconciliationVerifier($unreplicatedAnchor);
            Assert::assertThrows(AuditTamperException::class, static fn () => $wormVerifier->verifyParity('R-CLOSE'), 'Blocks REMOTE_WORM_UNREPLICATED');
            $unreplicatedAnchor->worm = true; $unreplicatedAnchor->tail = true;
            Assert::assertThrows(AuditTamperException::class, static fn () => $wormVerifier->verifyParity('R-CLOSE'), 'Blocks UNANCHORED_TAIL');
            $unreplicatedAnchor->tail = false;
            Assert::assertTrue($wormVerifier->verifyParity('R-CLOSE')->remoteReplicated, 'Reconciled WORM anchor passes cleanly');

            // 3. CLI uaos-phase1-close pauses at HUMAN_CHECKPOINT (exit 3), then accepts valid Ed25519 signature (exit 0)
            $dPath = $tmp . '/closure-dossier.json';
            file_put_contents($dPath, json_encode(['section27_criteria' => $mkCrit(12), 'assurance_items' => $mkItem(11), 'production_gates' => $gates]));
            $bin = dirname(__DIR__, 4) . '/bin/uaos-phase1-close';
            exec('"' . PHP_BINARY . '" "' . $bin . '" --root="' . $tmp . '" --dossier="' . $dPath . '"', $outPause, $codePause);
            Assert::assertEquals(3, $codePause, 'Closure pauses at HUMAN_CHECKPOINT (exit 3) without signature');

            $res = new PathResolver(projectRootDir: $tmp);
            $codec = new CanonicalJsonCodec();
            $canon = $codec->encodeObjectMap(['schema_version' => '2.0', 'alg' => 'Ed25519', 'key_id' => 'ed25519-hum-1', 'audience' => 'uaos-runtime:' . $res->getProjectSha256(), 'environment_fp' => 'closure', 'policy_version' => '4.4', 'run_id' => 'RUN-CLOSE', 'task_id' => 'PHASE1-CLOSURE', 'agent_id' => 'AUD-008', 'stage' => 13, 'operation' => 'STAGE_ADVANCE', 'authorizer_id' => 'human-authority', 'issued_at_utc' => time(), 'expires_at_utc' => time() + 600, 'nonce' => bin2hex(random_bytes(16)), 'operation_details' => new JsonObjectMap(['from_stage' => 12, 'to_stage' => 13, 'prerequisite_cert_hashes' => new JsonObjectMap(['g5' => $hash]), 'spec_or_plan_sha256' => $hash])]);
            $sigFile = $tmp . '/human-sig.json';
            file_put_contents($sigFile, $codec->encodeObjectMap(['payload' => json_decode($canon, false), 'signature_b64u' => rtrim(strtr(base64_encode(sodium_crypto_sign_detached("UAOS-GATE4-ED25519-V2\n" . $canon, $priv)), '+/', '-_'), '=')]));

            exec('"' . PHP_BINARY . '" "' . $bin . '" --root="' . $tmp . '" --dossier="' . $dPath . '" --human-signature="' . $sigFile . '"', $outOk, $codeOk);
            Assert::assertEquals(0, $codeOk, 'Verified external Ed25519 signature closes Phase 1 (exit 0)');
            Assert::assertStringContains('Accepted by Human Authority', implode("\n", $outOk), 'Closure records Accepted by Human Authority');
        } finally {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
            @rmdir($tmp);
        }
    }
}
