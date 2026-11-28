<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Integration\Bridge;

use PDO;
use UniversalAgentOS\Contracts\Adapters\AdapterLifecycleTerminatorInterface;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\WindowsRunnerBridgeInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\DTO\RunSubmission;
use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Exceptions\EnvironmentIncompatibleException;
use UniversalAgentOS\Provisioning\HostDeprovisioner;
use UniversalAgentOS\Provisioning\HostProvisioner;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeFactory;
use UniversalAgentOS\Runtime\Bridge\RunnerBridgeClient;
use UniversalAgentOS\Runtime\Bridge\RunnerBridgeServer;
use UniversalAgentOS\Runtime\Orchestrator;
use UniversalAgentOS\Runtime\RunStateRepository;
use UniversalAgentOS\Runtime\StageOutcomeMapper;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Security\Keys\M2mHmacKeyProvider;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies authenticated M2M IPC RunnerBridgeClient <-> RunnerBridgeServer split roles & provisioning gates (REM-G-01).
 */
final class RunnerBridgeClientTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_brg_' . bin2hex(random_bytes(4));
        $pd = $tmp . DIRECTORY_SEPARATOR . 'pd';
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');
        file_put_contents($tmp . '/index.php', "<?php\ndeclare(strict_types=1);\n");

        $runner = null;
        try {
            $kp = sodium_crypto_sign_keypair();
            $priv = sodium_crypto_sign_secretkey($kp);
            file_put_contents($tmp . '/.agent-os/.secrets/public/trusted-keys.json', json_encode(['keys' => [['key_id' => 'ed25519-test-1', 'alg' => 'Ed25519', 'purpose' => 'GATE4_APPROVAL', 'public_key_b64' => base64_encode(sodium_crypto_sign_publickey($kp)), 'status' => 'active']]]));
            $anchor = new class implements AuditTrustAnchorInterface {
                public function anchorCheckpoint(AuditAnchorSubmission $s, bool $ss = true): AuditCheckpointReceipt {
                    return new AuditCheckpointReceipt(AuditCheckpointReceipt::VERSION, $s->runId, $s->seq, $s->chainHeadHash, $s->requestId, 'n', 'k', time(), 's', true);
                }
                public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport {
                    return new AnchorConsistencyReport(true, $runId, 1, 'h', 1, 'h', false, true);
                }
            };
            $factory = new UaosRuntimeFactory();
            $runner = $factory->createContainer('runner', $tmp, ['program_data_base_dir' => $pd, 'trust_anchor' => $anchor]);
            /** @var PathResolverInterface $res */
            $res = $runner->get(PathResolverInterface::class);
            $ipcDir = $res->getProgramDataProjectDir() . DIRECTORY_SEPARATOR . 'secrets' . DIRECTORY_SEPARATOR . 'ipc';
            mkdir($ipcDir, 0755, true);
            $secret = base64_encode(random_bytes(32));
            file_put_contents($ipcDir . DIRECTORY_SEPARATOR . 'm2m-dev-to-runner.key', json_encode(['purpose' => 'M2M_INTEGRITY', 'channel' => 'dev-to-runner', 'project_hash' => $res->getProjectHash(), 'project_sha256' => $res->getProjectSha256(), 'active_kid' => 'k1', 'keys' => [['kid' => 'k1', 'purpose' => 'M2M_INTEGRITY', 'channel' => 'dev-to-runner', 'state' => 'ACTIVE', 'secret_b64' => $secret, 'valid_from_utc' => 1, 'valid_until_utc' => time() + 3600]]]));

            $hmac = new M2mHmacKeyProvider($res, $ipcDir);
            $srv = new RunnerBridgeServer($runner->get(Orchestrator::class), $runner->get(RunStateRepository::class), $runner->get(AdapterLifecycleTerminatorInterface::class), $hmac, $runner->get(PDO::class), allowedCallerSids: ['S-1-5-21-DEV']);

            $sub = $factory->createContainer('dev_submitter', $tmp, [
                'program_data_base_dir' => $pd, 'ipc_secrets_dir' => $ipcDir,
                'bridge_transport' => static fn (string $frame): string => $srv->handleRawFrame($frame, 'S-1-5-21-DEV'),
            ]);
            /** @var WindowsRunnerBridgeInterface $bridge */
            $bridge = $sub->get(WindowsRunnerBridgeInterface::class);

            $tkt = $bridge->submitRun(new RunSubmission('T-BRG-1', 'Fix minor typo in README', 'LCOR-001', 10, [], ['run_id' => 'RUN-BRG-1']));
            Assert::assertEquals(StageOutcomeMapper::STATE_AWAITING_GATE4, $tkt->status, 'Stage 10 submission pauses AWAITING_GATE4');
            Assert::assertEquals(StageOutcomeMapper::STATE_AWAITING_GATE4, $bridge->pollStatus('RUN-BRG-1')->lifecycleState, 'pollStatus reads AWAITING_GATE4 over IPC');

            $cancel = $bridge->cancelRun('RUN-BRG-1', 'User aborted');
            Assert::assertEquals(StageOutcomeMapper::STATE_CANCELLED, $cancel->lifecycleState, 'cancelRun transitions cleanly to CANCELLED');

            Assert::assertThrows(AuditTamperException::class, static fn () => $srv->handleRawFrame('bad', 'S-1-5-21-EVIL'), 'Unauthorized caller SID rejected');
            Assert::assertThrows(AuditTamperException::class, static fn () => (new RunnerBridgeClient($res, $hmac, static fn (string $f): string => substr($srv->handleRawFrame($f, 'S-1-5-21-DEV'), 0, -4) . 'XXXX'))->pollStatus('RUN-BRG-1'), 'Tampered IPC response HMAC fails closed');

            $plan = (new HostProvisioner($res))->provision($tmp, dryRun: true);
            Assert::assertEquals("uaos-runner-{$res->getProjectHash()}", $plan['runner_service'], 'HostProvisioner dry-run uses HD-03 hash naming');
            Assert::assertThrows(EnvironmentIncompatibleException::class, static fn () => (new HostProvisioner($res))->provision($tmp, dryRun: false, p3Authorized: false), 'HostProvisioner refuses mutation without P-3 authorization');
            Assert::assertThrows(EnvironmentIncompatibleException::class, static fn () => (new HostDeprovisioner($res))->deprovision($tmp, dryRun: false, p3Authorized: false), 'HostDeprovisioner refuses teardown without P-3 authorization');
        } finally {
            $runner?->shutdown();
            gc_collect_cycles();
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
            @rmdir($tmp);
        }
    }
}
