<?php

declare(strict_types=1);

namespace UniversalAgentOS\Llm\Adapters;

use UniversalAgentOS\Contracts\LlmDriverAdapterInterface;
use UniversalAgentOS\DTO\HttpTransferRequest;
use UniversalAgentOS\DTO\LlmEndpointConfig;
use UniversalAgentOS\DTO\LlmRequest;
use UniversalAgentOS\DTO\LlmResponse;
use UniversalAgentOS\Exceptions\LlmSchemaException;

/**
 * Wire translator for Anthropic Messages API endpoints (REM-B-01).
 */
final class AnthropicAdapter implements LlmDriverAdapterInterface
{
    public function getDriverId(): string { return 'anthropic'; }

    public function buildHttpRequest(LlmRequest $request, LlmEndpointConfig $config, string $bearerSecret): HttpTransferRequest
    {
        $sysParts = [];
        $msgs = [];
        foreach ($request->messages as $m) {
            if (($m['role'] ?? '') === 'system') { $sysParts[] = (string)($m['content'] ?? ''); } else { $msgs[] = $m; }
        }
        $payload = ['model' => $request->modelId, 'messages' => $msgs, 'max_tokens' => $request->maxOutputTokens, 'temperature' => $request->temperature];
        if ($sysParts !== []) { $payload['system'] = implode("\n\n", $sysParts); }
        if ($request->tools !== []) { $payload['tools'] = $request->tools; }

        return new HttpTransferRequest(
            method: 'POST',
            url: $config->endpointUrl,
            headers: ['x-api-key' => $bearerSecret, 'anthropic-version' => '2023-06-01', 'Content-Type' => 'application/json', 'Accept' => 'application/json'],
            body: json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
            connectTimeoutMs: $config->connectTimeoutMs,
            requestTimeoutMs: $config->requestTimeoutMs
        );
    }

    public function parseHttpResponse(int $statusCode, string $body, string $modelId, int $latencyMs): LlmResponse
    {
        $data = json_decode($body, true);
        if (!is_array($data) || !isset($data['content']) || !is_array($data['content'])) {
            throw new LlmSchemaException('Anthropic response missing content block array.');
        }
        $texts = [];
        $toolCalls = [];
        foreach ($data['content'] as $block) {
            if (!is_array($block)) { continue; }
            if (($block['type'] ?? '') === 'text') {
                $texts[] = (string)($block['text'] ?? '');
            } elseif (($block['type'] ?? '') === 'tool_use') {
                if (!isset($block['name']) || !is_array($block['input'] ?? null)) {
                    throw new LlmSchemaException('Malformed Anthropic tool_use content block.');
                }
                $toolCalls[] = ['id' => (string)($block['id'] ?? ''), 'name' => (string)$block['name'], 'arguments' => $block['input']];
            }
        }
        $usage = (array)($data['usage'] ?? []);
        return new LlmResponse(
            driver: 'anthropic',
            modelId: (string)($data['model'] ?? $modelId),
            content: implode("\n", $texts),
            toolCalls: $toolCalls,
            finishReason: (string)($data['stop_reason'] ?? 'end_turn'),
            inputTokens: (int)($usage['input_tokens'] ?? 0),
            outputTokens: (int)($usage['output_tokens'] ?? 0),
            latencyMs: $latencyMs
        );
    }
}
