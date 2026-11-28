<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\HttpTransferRequest;
use UniversalAgentOS\DTO\LlmEndpointConfig;
use UniversalAgentOS\DTO\LlmRequest;
use UniversalAgentOS\DTO\LlmResponse;

/**
 * Provider-neutral wire formatter translating unified LLM requests and HTTP responses per vendor driver.
 */
interface LlmDriverAdapterInterface
{
    public function getDriverId(): string;

    public function buildHttpRequest(
        LlmRequest $request,
        LlmEndpointConfig $config,
        string $bearerSecret
    ): HttpTransferRequest;

    /**
     * @throws \UniversalAgentOS\Exceptions\LlmSchemaException
     */
    public function parseHttpResponse(
        int $statusCode,
        string $body,
        string $modelId,
        int $latencyMs
    ): LlmResponse;
}
