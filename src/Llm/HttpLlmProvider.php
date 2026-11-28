<?php

declare(strict_types=1);

namespace UniversalAgentOS\Llm;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\LlmDriverAdapterInterface;
use UniversalAgentOS\Contracts\LlmProviderInterface;
use UniversalAgentOS\DTO\LlmEndpointConfig;
use UniversalAgentOS\DTO\LlmRequest;
use UniversalAgentOS\DTO\LlmResponse;
use UniversalAgentOS\Exceptions\LlmConfigurationException;
use UniversalAgentOS\Exceptions\LlmProviderException;
use UniversalAgentOS\Exceptions\LlmTimeoutException;
use UniversalAgentOS\Exceptions\RetrievalSecurityException;
use UniversalAgentOS\Llm\Adapters\AnthropicAdapter;
use UniversalAgentOS\Llm\Adapters\GeminiAdapter;
use UniversalAgentOS\Llm\Adapters\OpenAiCompatibleAdapter;
use UniversalAgentOS\Research\Retrieval\SecureHttpClient;

/**
 * Provider-neutral hardened LLM HTTP client enforcing allowlists, SSRF pinning, retries, and secret redaction (REM-B-01).
 */
final class HttpLlmProvider implements LlmProviderInterface
{
    /** @var array<string, LlmDriverAdapterInterface> */
    private array $adapters;

    /** @param array<int, LlmDriverAdapterInterface>|null $adapters */
    public function __construct(
        private readonly SecureHttpClient $httpClient,
        private readonly LlmEndpointConfig $endpointConfig,
        private readonly LlmCredentialLoader $credentialLoader,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly LlmRetryPolicy $retryPolicy = new LlmRetryPolicy(),
        private readonly LlmSecretRedactor $redactor = new LlmSecretRedactor(),
        private readonly LlmModelAllowlistValidator $allowlistValidator = new LlmModelAllowlistValidator(),
        ?array $adapters = null,
        private readonly string $runtimeRole = 'runner'
    ) {
        $this->adapters = [];
        foreach ($adapters ?? [new OpenAiCompatibleAdapter(), new AnthropicAdapter(), new GeminiAdapter()] as $a) {
            $this->adapters[$a->getDriverId()] = $a;
        }
    }

    public function complete(LlmRequest $request): LlmResponse
    {
        $this->allowlistValidator->assertAllowed($this->endpointConfig, $request->driver, $request->modelId);
        $adapter = $this->adapters[$request->driver] ?? throw new LlmConfigurationException("Unsupported driver '{$request->driver}'.");
        $secret = $this->credentialLoader->loadSecret($request->driver, $this->runtimeRole);
        $txReq = $adapter->buildHttpRequest($request, $this->endpointConfig, $secret);
        $maxAttempts = min(3, max(0, $this->endpointConfig->maxRetries)) + 1;
        $lastEx = null;

        for ($attempt = 0; $attempt < $maxAttempts; $attempt++) {
            $t0 = microtime(true);
            try {
                $http = $this->httpClient->request($txReq->method, $txReq->url, $txReq->headers, $txReq->body);
            } catch (\Throwable $e) {
                $scrubbed = $this->redactor->scrub($e->getMessage(), [$secret]);
                $isTimeout = stripos($scrubbed, 'timed out') !== false || stripos($scrubbed, 'timeout') !== false;
                $lastEx = $isTimeout ? new LlmTimeoutException($scrubbed, 0, $e) : $this->retryPolicy->mapTerminalException(0, $scrubbed);
                $this->auditWriter->appendEvent($request->runId, 'LLM_TRANSPORT_ERROR', ['attempt' => $attempt + 1, 'error' => $scrubbed]);
                if ($attempt + 1 < $maxAttempts) { $this->retryPolicy->backoff($attempt); continue; }
                throw $lastEx;
            }

            $status = (int)($http['status_code'] ?? 0);
            $latencyMs = (int)round((microtime(true) - $t0) * 1000);
            if ($status >= 200 && $status < 300) {
                $parsed = $adapter->parseHttpResponse($status, (string)($http['body'] ?? ''), $request->modelId, $latencyMs);
                $cost = $this->allowlistValidator->calculateCostMicroUsd($this->endpointConfig, $parsed->modelId, $parsed->inputTokens, $parsed->outputTokens);
                $enriched = new LlmResponse($parsed->driver, $parsed->modelId, $parsed->content, $parsed->toolCalls, $parsed->finishReason, $parsed->inputTokens, $parsed->outputTokens, $cost, $parsed->latencyMs, $parsed->metadata);
                $this->auditWriter->appendEvent($request->runId, 'LLM_COMPLETION_RECORDED', ['driver' => $enriched->driver, 'model' => $enriched->modelId, 'in_tokens' => $enriched->inputTokens, 'out_tokens' => $enriched->outputTokens, 'cost_microusd' => $enriched->costMicroUsd]);
                return $enriched;
            }

            $scrubbedBody = $this->redactor->scrub((string)($http['body'] ?? ''), [$secret]);
            $lastEx = $this->retryPolicy->mapTerminalException($status, substr($scrubbedBody, 0, 240));
            $this->auditWriter->appendEvent($request->runId, 'LLM_HTTP_ERROR', ['status' => $status, 'attempt' => $attempt + 1, 'error' => $scrubbedBody]);
            if ($this->retryPolicy->isRetryableStatus($status) && $attempt + 1 < $maxAttempts) {
                $retryAfter = $http['headers']['retry-after'] ?? null;
                $this->retryPolicy->backoff($attempt, is_string($retryAfter) ? $retryAfter : null);
                continue;
            }
            throw $lastEx;
        }
        throw $lastEx ?? new LlmProviderException('LLM completion exhausted without valid response.');
    }
}
