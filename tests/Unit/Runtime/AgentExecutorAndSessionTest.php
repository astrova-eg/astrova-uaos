<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Runtime;

use UniversalAgentOS\Adapters\Context\AgentContextLoader;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\LlmProviderInterface;
use UniversalAgentOS\DTO\LlmBudgetPolicy;
use UniversalAgentOS\DTO\LlmEndpointConfig;
use UniversalAgentOS\DTO\LlmRequest;
use UniversalAgentOS\DTO\LlmResponse;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Exceptions\LlmBudgetExceededException;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Governance\Authority\AuthorityMatrixLoader;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Runtime\Execution\AgentExecutor;
use UniversalAgentOS\Runtime\Execution\AgentToolDispatcher;
use UniversalAgentOS\Runtime\Execution\ExecutionSessionFactory;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Runtime\PromptBuilder;
use UniversalAgentOS\Runtime\SkillEngine;
use UniversalAgentOS\Runtime\TaskEnvelope;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Gateway\ToolGatewayFactory;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\Win32\Win32FsGuard;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies REM-B-02: pre-model identity check, tool filtering, multi-turn loop, budgets, and CANCEL_RUN.
 */
final class AgentExecutorAndSessionTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_b02_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');
        file_put_contents($tmp . '/readme.txt', 'UAOS-EXEC-OK');

        try {
            $res = new PathResolver(projectRootDir: $tmp, programDataBaseDir: $tmp . '/pd');
            $pv = new PathValidator($res); $guard = new Win32FsGuard();
            $audit = new JsonlAuditLogWriter($res);
            $nonces = new PersistentNonceStore($res, $guard);
            $pdo = (new SqliteSchemaManager($res, null, $guard))->upgradeToV2();
            $taskRuns = new SqliteTaskRunRepository($pdo);
            $verifier = new Gate4Verifier($res, $nonces, $pv, new PinnedEd25519KeyProvider($res), $audit);
            $auth = new AuthorityPolicyValidator($res, $audit);
            $gw = ToolGatewayFactory::build($res, $pv, $verifier, $audit, $nonces, $guard);
            $loader = new AgentContextLoader($res, $auth, new SkillEngine($res, $auth), $audit);
            $disp = new AgentToolDispatcher($auth, $gw, $audit);
            $roleIdx = new AgentRoleIndex($res, new AuthorityMatrixLoader($res));
            $cfg = new LlmEndpointConfig('openai', 'https://api.example.test', ['gpt-4o-mini' => ['context_window' => 128000]]);
            $factory = new ExecutionSessionFactory($taskRuns, $audit);

            // 1. Pre-model A01 denial (0 LLM calls)
            $llmHits = 0;
            $spyLlm = new class($llmHits) implements LlmProviderInterface {
                public function __construct(private int &$h) {}
                public function complete(LlmRequest $req): LlmResponse { $this->h++; return new LlmResponse('openai', $req->modelId, 'ok'); }
            };
            $exec = new AgentExecutor($spyLlm, $loader, $disp, $taskRuns, $audit, new PromptBuilder($res), $roleIdx, $cfg);
            $s0 = $factory->createStarted('RUN-A01', 'T-A01');
            Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $exec->executeTurnLoop(new TaskEnvelope('T-A01', 'Do work', 'A01'), $s0), 'Legacy A01 denied pre-model');
            Assert::assertEquals(0, $llmHits, 'Zero LLM calls made for rejected A01 identity');

            // 2. Role tool schema filtering (ORCH-001 lacks write_file)
            $orchTools = array_map(static fn (array $t): string => $t['function']['name'], $disp->getAuthorizedToolSchemas('ORCH-001', 'RUN-FILT'));
            Assert::assertFalse(in_array('write_file', $orchTools, true), 'ORCH-001 excluded from write_file schema (HD-04)');

            // 3. Multi-turn real read_file tool call + usage accounting
            $turnCalls = 0;
            $multiLlm = new class($turnCalls) implements LlmProviderInterface {
                public function __construct(private int &$c) {}
                public function complete(LlmRequest $req): LlmResponse
                {
                    $this->c++;
                    if ($this->c === 1) {
                        return new LlmResponse('openai', $req->modelId, '', [['id' => 't1', 'name' => 'read_file', 'arguments' => ['path' => 'readme.txt']]], 'tool_calls', 120, 40, 50);
                    }
                    return new LlmResponse('openai', $req->modelId, 'READ=' . $req->messages[3]['content'], [], 'stop', 200, 60, 80);
                }
            };
            $exec2 = new AgentExecutor($multiLlm, $loader, $disp, $taskRuns, $audit, new PromptBuilder($res), $roleIdx, $cfg);
            $s2 = $factory->createStarted('RUN-MULTI', 'T-MULTI');
            $res2 = $exec2->executeTurnLoop(new TaskEnvelope('T-MULTI', 'Read readme.txt cleanly', 'LCOR-001', 4), $s2);
            Assert::assertTrue($res2->isSuccess(), 'Multi-turn execution succeeded');
            Assert::assertStringContains('UAOS-EXEC-OK', $res2->output, 'Tool output returned cleanly to Turn 2 LLM');
            Assert::assertEquals(['requests' => 2, 'input_tokens' => 320, 'output_tokens' => 100, 'cost_microusd' => 130], $taskRuns->getSessionLlmUsage($s2->getSessionId()), 'uaos_llm_usage persisted exact session counts');

            // 4. Budget cap & CANCEL_RUN tests
            $sCap = $factory->createStarted('RUN-CAP', 'T-CAP', new LlmBudgetPolicy(maxTurnsPerRun: 1));
            $loopLlm = new class implements LlmProviderInterface {
                public function complete(LlmRequest $req): LlmResponse { return new LlmResponse('openai', $req->modelId, '', [['id' => 't', 'name' => 'read_file', 'arguments' => ['path' => 'readme.txt']]], 'tool_calls', 10, 10, 5); }
            };
            $execCap = new AgentExecutor($loopLlm, $loader, $disp, $taskRuns, $audit, new PromptBuilder($res), $roleIdx, $cfg);
            Assert::assertThrows(LlmBudgetExceededException::class, static fn () => $execCap->executeTurnLoop(new TaskEnvelope('T-CAP', 'Loop', 'LCOR-001'), $sCap), 'Turn budget exceeding maxTurnsPerRun throws LlmBudgetExceededException');
            Assert::assertEquals('BLOCKED', $taskRuns->findRun('RUN-CAP')?->status, 'Exhausted run marked BLOCKED in uaos_task_runs');

            $sCan = $factory->createStarted('RUN-CAN', 'T-CAN');
            $cancelLlm = new class($sCan) implements LlmProviderInterface {
                public function __construct(private \UniversalAgentOS\Contracts\ExecutionSessionInterface $s) {}
                public function complete(LlmRequest $req): LlmResponse { $this->s->requestAbort('T-CAN', 'graceful', 'stop now'); return new LlmResponse('openai', $req->modelId, '', [['id' => 't', 'name' => 'read_file', 'arguments' => ['path' => 'readme.txt']]], 'tool_calls', 10, 10, 5); }
            };
            $resCan = (new AgentExecutor($cancelLlm, $loader, $disp, $taskRuns, $audit, new PromptBuilder($res), $roleIdx, $cfg))->executeTurnLoop(new TaskEnvelope('T-CAN', 'Abort test', 'LCOR-001'), $sCan);
            Assert::assertEquals('CANCELLED', $resCan->status, 'CANCEL_RUN stops loop cleanly with CANCELLED outcome');
            Assert::assertEquals('CANCELLED', $taskRuns->findRun('RUN-CAN')?->status, 'CANCELLED state persisted to uaos_task_runs');
        } finally {
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $f) {
                $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname()));
            }
            @rmdir($tmp);
        }
    }
}
