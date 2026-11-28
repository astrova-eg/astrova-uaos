<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Integration\Runtime;

use UniversalAgentOS\Audit\AuditChainVerifier;
use UniversalAgentOS\Contracts\AgentExecutorInterface;
use UniversalAgentOS\Contracts\LlmProviderInterface;
use UniversalAgentOS\Contracts\Retrieval\HttpTransferExecutorInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\DTO\HttpTransferRequest;
use UniversalAgentOS\DTO\HttpTransferResponse;
use UniversalAgentOS\DTO\LlmEndpointConfig;
use UniversalAgentOS\Llm\HttpLlmProvider;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeFactory;
use UniversalAgentOS\Runtime\Orchestrator;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Runtime\StageOutcomeMapper;
use UniversalAgentOS\Runtime\TaskEnvelope;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies no-LLM operational readiness, real CLI/MCP Stage 1-9 flows, Stage 10+/mutating Gate 4/5
 * preservation, and ResearchRegistrar future-LLM extensibility without TypeError.
 */
final class NoLlmOperationalAndExtensibilityTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_nollm_' . bin2hex(random_bytes(4));
        mkdir($tmp, 0755, true);
        file_put_contents($tmp . '/composer.json', json_encode(['name' => 'uaos/nollm-smoke', 'description' => 'No-LLM runtime fixture', 'license' => 'MIT', 'require' => ['php' => '>=8.2']], JSON_PRETTY_PRINT));
        file_put_contents($tmp . '/index.php', "<?php\ndeclare(strict_types=1);\necho 'OK';\n");
        $factory = new UaosRuntimeFactory();
        $bin = dirname(__DIR__, 3) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'agent-os';
        try {
            // 1. All runtime roles initialize cleanly without llm_endpoint, API key, or trust_anchor
            foreach (['cli', 'runner', 'audit', 'dev_submitter'] as $role) {
                $c = $factory->createContainer($role, $tmp);
                Assert::assertFalse($c->has(LlmProviderInterface::class), "No LlmProvider bound in {$role} without config");
                Assert::assertFalse($c->has(AgentExecutorInterface::class), "No AgentExecutor bound in {$role} without config");
                Assert::assertFalse($c->has(LlmEndpointConfig::class), "No LlmEndpointConfig bound in {$role} without config");
                if ($role === 'cli' || $role === 'runner') {
                    Assert::assertTrue($c->get(Orchestrator::class) instanceof Orchestrator, "Orchestrator composes without LLM or trust_anchor in {$role}");
                }
                $c->shutdown();
            }
            // 2. Real CLI subprocess suite & STDIO MCP without LLM
            Assert::assertEquals(0, self::cli($bin, $tmp, ['init'])['code'], 'CLI init succeeds without LLM');
            Assert::assertEquals(0, self::cli($bin, $tmp, ['profile:discover'])['code'], 'CLI profile:discover succeeds without LLM');
            Assert::assertEquals(0, self::cli($bin, $tmp, ['profile:review'])['code'], 'CLI profile:review succeeds without LLM');
            Assert::assertTrue(str_contains(self::cli($bin, $tmp, ['doctor', '--json'])['out'], 'project_hash'), 'CLI doctor emits diagnostics without LLM');
            Assert::assertEquals(0, self::cli($bin, $tmp, ['research:reindex'])['code'], 'CLI research:reindex succeeds without LLM');
            Assert::assertEquals(1, self::cli($bin, $tmp, ['audit:verify', 'MISSING-RUN'])['code'], 'audit:verify fails closed without LLM');
            Assert::assertEquals(1, self::cli($bin, $tmp, ['gate4:verify', '{}', '--task=T1'])['code'], 'gate4:verify fails closed without LLM');
            self::verifyMcpStdio($bin, $tmp);
            // 3. Stage 1-9 non-LLM runs succeed with real SQLite state, VerificationRunner, and JSONL audit
            $r1 = self::cli($bin, $tmp, ['run', '--task=NLLM-S1', '--prompt=Fix minor typo', '--stage=1', '--run=RUN-NLLM-S1']);
            Assert::assertEquals(0, $r1['code'], "Stage 1 no-LLM run succeeded: {$r1['out']}");
            $r9 = self::cli($bin, $tmp, ['run', '--task=NLLM-S9', '--prompt=Fix typo in docblock comment', '--stage=9', '--verify=syntax,governance', '--run=RUN-NLLM-S9']);
            Assert::assertEquals(0, $r9['code'], "Stage 9 multi-category no-LLM run succeeded: {$r9['out']}");
            $check = $factory->createContainer('audit', $tmp);
            $repo = $check->get(TaskRunRepositoryInterface::class);
            $rec1 = $repo->findRun('RUN-NLLM-S1');
            Assert::assertEquals(StageOutcomeMapper::STATE_CLOSED_VERIFIED, $rec1?->status, 'SQLite persisted CLOSED_VERIFIED for Stage 1 no-LLM run');
            Assert::assertEquals('CONFIRMED', $rec1?->auditConfirmationState, 'Local SQLite/JSONL outbox confirmed without trust_anchor');
            Assert::assertTrue(count($repo->findVerificationResults('RUN-NLLM-S9')) === 2, 'Stage 9 persisted 2 verification results');
            $chain = (new AuditChainVerifier(new PathResolver(projectRootDir: $tmp)))->verifyRunLog('RUN-NLLM-S1');
            Assert::assertTrue($chain->valid && $chain->highestLocalSeq >= 2, 'Valid hash-chained JSONL audit written for Stage 1 run');
            $check->shutdown();
            // 4. L2 without research & Stage 10+ / --mutating / --requires-gate4 STILL fail closed / pause
            Assert::assertEquals(2, self::cli($bin, $tmp, ['run', '--task=NLLM-L2', '--prompt=Architect distributed microservices gateway', '--stage=2'])['code'], 'Stage 2 L2 blocked without research dossier');
            Assert::assertEquals(3, self::cli($bin, $tmp, ['run', '--task=NLLM-S10', '--prompt=Fix minor typo', '--stage=10'])['code'], 'Stage 10 pauses at AWAITING_GATE4');
            Assert::assertEquals(3, self::cli($bin, $tmp, ['run', '--task=NLLM-MUT', '--prompt=Fix minor typo', '--stage=2', '--mutating'])['code'], 'Stage 2 --mutating requires Gate 4');
            Assert::assertEquals(3, self::cli($bin, $tmp, ['run', '--task=NLLM-RG4', '--prompt=Fix minor typo', '--stage=2', '--requires-gate4'])['code'], 'Stage 2 --requires-gate4 requires Gate 4');
            Assert::assertEquals(2, self::cli($bin, $tmp, ['run', '--task=NLLM-FORGE', '--prompt=Fix minor typo', '--stage=10', '--gate4-token={"bad":true}'])['code'], 'Stage 10 forged token fails closed without trust_anchor');
            // 5. Future LLM config wiring (ResearchRegistrar:52 TypeError fix) via option & config.json
            self::verifyFutureLlmExtensibility($factory, $tmp);
        } finally {
            gc_collect_cycles();
            self::rmDir($tmp);
        }
    }

    private static function verifyMcpStdio(string $bin, string $tmp): void
    {
        $reqs = json_encode(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'initialize', 'params' => []]) . "\n"
            . json_encode(['jsonrpc' => '2.0', 'id' => 2, 'method' => 'tools/call', 'params' => ['name' => 'uaos_read_file', 'arguments' => ['agent_id' => 'ORCH-001', 'path' => 'index.php']]]) . "\n";
        $proc = proc_open([PHP_BINARY, $bin, 'mcp:serve', '--root=' . $tmp], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $tmp, null, ['bypass_shell' => true]);
        Assert::assertTrue(is_resource($proc), 'MCP stdio subprocess started');
        fwrite($pipes[0], $reqs); fclose($pipes[0]);
        $stdout = (string)stream_get_contents($pipes[1]);
        fclose($pipes[1]); fclose($pipes[2]); proc_close($proc);
        Assert::assertStringContains("echo 'OK';", $stdout, 'MCP stdio read index.php cleanly without LLM');
    }

    private static function verifyFutureLlmExtensibility(UaosRuntimeFactory $factory, string $tmp): void
    {
        $res = new PathResolver(projectRootDir: $tmp, programDataBaseDir: $tmp . '/pd');
        $keyFile = $res->getProgramDataProjectDir() . '/secrets/runner/llm.key';
        mkdir(dirname($keyFile), 0755, true);
        file_put_contents($keyFile, 'sk-future-test-secret-0001');
        $exec = new class implements HttpTransferExecutorInterface {
            public function execute(HttpTransferRequest $req, ?callable $shouldAbort = null): HttpTransferResponse {
                return new HttpTransferResponse(200, [], (string)json_encode(['model' => 'gpt-4o-mini', 'choices' => [['message' => ['content' => 'LLM_FUTURE_OK'], 'finish_reason' => 'stop']], 'usage' => ['prompt_tokens' => 10, 'completion_tokens' => 4]]));
            }
        };
        $ep = new LlmEndpointConfig('openai', 'https://93.184.216.34/v1/chat/completions', ['gpt-4o-mini' => ['context_window' => 128000]], maxRetries: 0);
        $optRunner = $factory->createContainer('runner', $tmp, ['llm_endpoint' => $ep, 'program_data_base_dir' => $tmp . '/pd', 'llm_http_executor' => $exec]);
        Assert::assertTrue($optRunner->get(LlmProviderInterface::class) instanceof HttpLlmProvider, 'ResearchRegistrar instantiates HttpLlmProvider without TypeError');
        $runRes = $optRunner->get(Orchestrator::class)->execute(new TaskEnvelope('T-FUT-1', 'Fix typo in index', 'LCOR-001', 1, [], ['run_id' => 'RUN-FUT-1']));
        Assert::assertTrue($runRes->isSuccess() && str_contains($runRes->output, 'LLM_FUTURE_OK'), 'Future LLM option executes AgentExecutor + Verification cleanly');
        Assert::assertEquals(StageOutcomeMapper::STATE_BLOCKED, $optRunner->get(Orchestrator::class)->execute(new TaskEnvelope('T-FUT-M', 'Fix typo', 'LCOR-001', 2, [], ['mutating' => true, 'gate4_token' => '{}']))->status, 'Mutating Stage 2 without trust_anchor still fails closed');
        $optRunner->shutdown();

        $cfgFile = $tmp . '/.agent-os/config.json';
        $cfg = json_decode((string)file_get_contents($cfgFile), true) ?: [];
        $cfg['llm'] = ['driver' => 'openai', 'endpoint_url' => 'https://93.184.216.34/v1/chat/completions', 'allowed_models' => ['gpt-4o-mini' => ['context_window' => 128000]]];
        file_put_contents($cfgFile, (string)json_encode($cfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        $cfgRunner = $factory->createContainer('runner', $tmp, ['program_data_base_dir' => $tmp . '/pd', 'llm_http_executor' => $exec]);
        Assert::assertTrue($cfgRunner->has(LlmProviderInterface::class) && $cfgRunner->has(AgentExecutorInterface::class), 'Declarative .agent-os/config.json llm binds LlmProvider and AgentExecutor cleanly');
        $cfgRunner->shutdown();
    }

    /** @param array<int, string> $args @return array{code: int, out: string} */
    private static function cli(string $bin, string $root, array $args): array
    {
        $proc = proc_open(array_merge([PHP_BINARY, $bin], $args, ['--root=' . $root]), [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root, null, ['bypass_shell' => true]);
        fclose($pipes[0]);
        $out = trim((string)stream_get_contents($pipes[1]) . "\n" . (string)stream_get_contents($pipes[2]));
        fclose($pipes[1]); fclose($pipes[2]);
        return ['code' => is_resource($proc) ? proc_close($proc) : 1, 'out' => $out];
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) { return; }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
        @rmdir($dir);
    }
}
