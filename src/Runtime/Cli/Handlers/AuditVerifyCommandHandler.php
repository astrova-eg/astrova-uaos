<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Cli\Handlers;

use Throwable;
use UniversalAgentOS\Audit\AuditChainVerifier;
use UniversalAgentOS\Contracts\Cli\CliCommandHandlerInterface;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\Runtime\Cli\CliInput;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;

/**
 * Pure-PHP JSONL audit-chain & Ed25519 anchor receipt verification handler (REM-H-05).
 */
final class AuditVerifyCommandHandler implements CliCommandHandlerInterface
{
    public function execute(CliInput $input, CliOutputWriter $output): int
    {
        try {
            $runId = trim((string)($input->getArgument('runId') ?? $input->getOption('run', '')));
            if ($runId === '') {
                $output->error('Audit Verification FAILED: runId is required.');
                return 1;
            }
            $rootOpt = $input->getOption('root', $input->projectRoot);
            $resolver = new PathResolver(projectRootDir: is_string($rootOpt) && $rootOpt !== '' ? $rootOpt : null);
            $verifier = new AuditChainVerifier($resolver, new PinnedEd25519KeyProvider($resolver));

            $receipt = null;
            $receiptPath = $input->getOption('anchor-receipt');
            if (is_string($receiptPath) && $receiptPath !== '' && is_file($receiptPath)) {
                $r = json_decode((string)file_get_contents($receiptPath), true);
                if (is_array($r)) {
                    $receipt = new AuditCheckpointReceipt(
                        (string)($r['version'] ?? ''), (string)($r['run_id'] ?? ''), (int)($r['seq'] ?? -1),
                        (string)($r['chain_head_hash'] ?? ''), (string)($r['request_id'] ?? ''), (string)($r['request_nonce_echo'] ?? ''),
                        (string)($r['key_id'] ?? ''), (int)($r['issued_at_utc'] ?? 0), (string)($r['signature_b64u'] ?? ''),
                        (bool)($r['remote_replicated'] ?? false), isset($r['remote_object_key']) ? (string)$r['remote_object_key'] : null
                    );
                }
            }
            $report = $verifier->verifyRunLog($runId, $receipt);
            $output->info("Audit Chain VERIFIED for run '{$runId}' (highest_seq={$report->highestLocalSeq}, head={$report->localHeadHash}).");
            return 0;
        } catch (Throwable $e) {
            $output->error('Audit Verification FAILED: ' . $e->getMessage());
            return 1;
        }
    }
}
