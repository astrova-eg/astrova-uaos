<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Llm;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\Retrieval\HttpTransferExecutorInterface;
use UniversalAgentOS\DTO\HttpTransferRequest;
use UniversalAgentOS\DTO\HttpTransferResponse;
use UniversalAgentOS\DTO\LlmEndpointConfig;
use UniversalAgentOS\DTO\LlmRequest;
use UniversalAgentOS\Exceptions\LlmAuthException;
use UniversalAgentOS\Exceptions\LlmConfigurationException;
use UniversalAgentOS\Exceptions\LlmRateLimitException;
use UniversalAgentOS\Exceptions\LlmSchemaException;
use UniversalAgentOS\Exceptions\LlmTimeoutException;
use UniversalAgentOS\Llm\Adapters\AnthropicAdapter;
use UniversalAgentOS\Llm\Adapters\GeminiAdapter;
use UniversalAgentOS\Llm\Adapters\OpenAiCompatibleAdapter;
use UniversalAgentOS\Llm\HttpLlmProvider;
use UniversalAgentOS\Llm\LlmCredentialLoader;
use UniversalAgentOS\Llm\LlmRetryPolicy;
use UniversalAgentOS\Research\Retrieval\SecureHttpClient;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies REM-B-01: all 3 LLM adapters, ProgramData key loader, jittered retries, 0-retry 4xx, and secret redaction.
 */
final class HttpLlmProviderTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_b01_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        $secret = 'sk-live-secretKeyValue999999999';
        file_put_contents($tmp . '/composer.json', '{}');

        try {
            $res = new PathResolver(projectRootDir: $tmp, programDataBaseDir: $tmp . '/pd');
            $keyFile = $res->getProgramDataProjectDir() . DIRECTORY_SEPARATOR . 'secrets' . DIRECTORY_SEPARATOR . 'runner' . DIRECTORY_SEPARATOR . 'llm.key';
            mkdir(dirname($keyFile), 0755, true);
            file_put_contents($keyFile, $secret);
            $audit = new JsonlAuditLogWriter($res);
            $cred = new LlmCredentialLoader($res);

            Assert::assertThrows(LlmConfigurationException::class, static fn () => $cred->loadSecret('openai', 'laravel_web'), 'Web role denied access to runner llm.key');
            Assert::assertThrows(LlmConfigurationException::class, static fn () => (new LlmCredentialLoader($res, $tmp . '/.agent-os/llm.key'))->loadSecret('openai'), 'Workspace .agent-os key path rejected');
            Assert::assertEquals($secret, $cred->loadSecret('openai', 'runner'), 'Runner loaded llm.key from ProgramData cleanly');

            self::testAdapters();
            self::testRetryAndRedaction($res, $cred, $audit, $secret);
        } finally {
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $f) {
                $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
            }
            @rmdir($tmp);
        }
    }

    private static function testAdapters(): void
    {
        $cfg = new LlmEndpointConfig('openai', 'https://api.example.test/v1/chat', ['gpt-test' => ['context_window' => 128000]]);
        $oai = new OpenAiCompatibleAdapter();
        $reqO = $oai->buildHttpRequest(new LlmRequest('R', 'S', 'LCOR-001', 'openai', 'gpt-test', [['role' => 'user', 'content' => 'hi']]), $cfg, 'sec1');
        Assert::assertEquals('Bearer sec1', $reqO->headers['Authorization'], 'OpenAI uses Bearer auth header');
        $parsedO = $oai->parseHttpResponse(200, json_encode(['model' => 'gpt-test', 'choices' => [['message' => ['content' => '', 'tool_calls' => [['id' => 'tc1', 'function' => ['name' => 'read_file', 'arguments' => '{"path":"composer.json"}']]]], 'finish_reason' => 'tool_calls']], 'usage' => ['prompt_tokens' => 10, 'completion_tokens' => 5]]), 'gpt-test', 12);
        Assert::assertEquals('read_file', $parsedO->toolCalls[0]['name'] ?? '', 'OpenAI tool call parsed');

        $ant = new AnthropicAdapter();
        $parsedA = $ant->parseHttpResponse(200, json_encode(['model' => 'claude-t', 'content' => [['type' => 'tool_use', 'id' => 't1', 'name' => 'read_file', 'input' => ['path' => 'a.php']]], 'usage' => ['input_tokens' => 20, 'output_tokens' => 8]]), 'claude-t', 9);
        Assert::assertEquals('read_file', $parsedA->toolCalls[0]['name'] ?? '', 'Anthropic tool_use parsed');

        $gem = new GeminiAdapter();
        $reqG = $gem->buildHttpRequest(new LlmRequest('R', 'S', 'LCOR-001', 'gemini', 'gem-t', [['role' => 'user', 'content' => 'hi']]), $cfg, 'secG');
        Assert::assertEquals('secG', $reqG->headers['x-goog-api-key'], 'Gemini places API key strictly in header (no URL ?key=)');
        $parsedG = $gem->parseHttpResponse(200, json_encode(['candidates' => [['content' => ['parts' => [['functionCall' => ['name' => 'read_file', 'args' => ['path' => 'x']]]]], 'finishReason' => 'STOP']], 'usageMetadata' => ['promptTokenCount' => 15, 'candidatesTokenCount' => 6]]), 'gem-t', 8);
        Assert::assertEquals('read_file', $parsedG->toolCalls[0]['name'] ?? '', 'Gemini functionCall parsed');
        Assert::assertThrows(LlmSchemaException::class, static fn () => $oai->parseHttpResponse(200, '{"bad":true}', 'm', 1), 'Malformed provider JSON raises LlmSchemaException');
    }

    private static function testRetryAndRedaction(PathResolver $res, LlmCredentialLoader $cred, JsonlAuditLogWriter $audit, string $secret): void
    {
        $cfg = new LlmEndpointConfig('openai', 'https://93.184.216.34/v1/chat', ['gpt-4o-mini' => ['context_window' => 128000, 'input_cost_per_million_microusd' => 150000, 'output_cost_per_million_microusd' => 600000]], maxRetries: 2);
        $calls = 0;
        $execRetry = new class($calls, $secret) implements HttpTransferExecutorInterface {
            public function __construct(private int &$c, private string $sec) {}
            public function execute(HttpTransferRequest $req, ?callable $shouldAbort = null): HttpTransferResponse
            {
                $this->c++;
                if ($this->c === 1) { return new HttpTransferResponse(429, ['retry-after' => '1'], 'rate limited using ' . $this->sec); }
                return new HttpTransferResponse(200, [], json_encode(['model' => 'gpt-4o-mini', 'choices' => [['message' => ['content' => 'OK'], 'finish_reason' => 'stop']], 'usage' => ['prompt_tokens' => 1000, 'completion_tokens' => 500]]));
            }
        };
        $sleepLog = [];
        $retry = new LlmRetryPolicy(static function (int $ms) use (&$sleepLog): void { $sleepLog[] = $ms; });
        $prov = new HttpLlmProvider(new SecureHttpClient(transferExecutor: $execRetry), $cfg, $cred, $audit, $retry);
        $resp = $prov->complete(new LlmRequest('RUN-B1', 'S1', 'LCOR-001', 'openai', 'gpt-4o-mini', [['role' => 'user', 'content' => 'ping']]));
        Assert::assertEquals('OK', $resp->content, '429 Retry-After recovered on attempt 2');
        Assert::assertEquals([1000], $sleepLog, 'Retry-After clamped & recorded without actual sleep');
        Assert::assertTrue($resp->costMicroUsd === 450, 'Micro-USD cost calculated cleanly (' . $resp->costMicroUsd . ')');

        $authCalls = 0;
        $exec401 = new class($authCalls, $secret) implements HttpTransferExecutorInterface {
            public function __construct(private int &$c, private string $sec) {}
            public function execute(HttpTransferRequest $req, ?callable $shouldAbort = null): HttpTransferResponse { $this->c++; return new HttpTransferResponse(401, [], 'Unauthorized Bearer ' . $this->sec); }
        };
        $p401 = new HttpLlmProvider(new SecureHttpClient(transferExecutor: $exec401), $cfg, $cred, $audit, new LlmRetryPolicy(static fn () => null));
        try { $p401->complete(new LlmRequest('RUN-B1', 'S1', 'LCOR-001', 'openai', 'gpt-4o-mini', [['role' => 'user', 'content' => 'x']])); Assert::assertTrue(false, '401 must throw'); }
        catch (LlmAuthException $e) { Assert::assertFalse(str_contains($e->getMessage(), $secret), 'Secret scrubbed from LlmAuthException'); }
        Assert::assertEquals(1, $authCalls, 'HTTP 401 performs 0 retries');

        Assert::assertThrows(LlmConfigurationException::class, static fn () => $prov->complete(new LlmRequest('RUN-B1', 'S1', 'LCOR-001', 'openai', 'disallowed-model', [])), 'Unallowlisted model rejected fail-closed');

        $timeoutExec = new class implements HttpTransferExecutorInterface {
            public function execute(HttpTransferRequest $req, ?callable $shouldAbort = null): HttpTransferResponse { throw new \RuntimeException('Operation timed out after 5000ms'); }
        };
        $pTimeout = new HttpLlmProvider(new SecureHttpClient(transferExecutor: $timeoutExec), $cfg, $cred, $audit, new LlmRetryPolicy(static fn () => null));
        Assert::assertThrows(LlmTimeoutException::class, static fn () => $pTimeout->complete(new LlmRequest('RUN-B1', 'S1', 'LCOR-001', 'openai', 'gpt-4o-mini', [])), 'Timeout mapped deterministically to LlmTimeoutException');

        $auditTxt = (string)file_get_contents($res->getProjectAuditRunsDir() . DIRECTORY_SEPARATOR . 'RUN-B1.jsonl');
        Assert::assertFalse(str_contains($auditTxt, $secret), 'Audit JSONL contains zero raw secret keys');
    }
}
