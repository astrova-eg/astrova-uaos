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
 * Wire translator for OpenAI-compatible Chat Completions endpoints (REM-B-01).
 */
final class OpenAiCompatibleAdapter implements LlmDriverAdapterInterface
{
    public function getDriverId(): string { return 'openai'; }

    public function buildHttpRequest(LlmRequest $request, LlmEndpointConfig $config, string $bearerSecret): HttpTransferRequest
    {
        $payload = ['model' => $request->modelId, 'messages' => $request->messages, 'max_tokens' => $request->maxOutputTokens, 'temperature' => $request->temperature];
        if ($request->tools !== []) { $payload['tools'] = $request->tools; }
        return new HttpTransferRequest(
            method: 'POST',
            url: $config->endpointUrl,
            headers: ['Authorization' => 'Bearer ' . $bearerSecret, 'Content-Type' => 'application/json', 'Accept' => 'application/json'],
            body: json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
            connectTimeoutMs: $config->connectTimeoutMs,
            requestTimeoutMs: $config->requestTimeoutMs
        );
    }

    public function parseHttpResponse(int $statusCode, string $body, string $modelId, int $latencyMs): LlmResponse
    {
        $data = json_decode($body, true);
        if (!is_array($data) || !isset($data['choices'][0]['message']) || !is_array($data['choices'][0]['message'])) {
            throw new LlmSchemaException('OpenAI-compatible response missing choices[0].message schema.');
        }
        $msg = $data['choices'][0]['message'];
        $toolCalls = [];
        foreach ((array)($msg['tool_calls'] ?? []) as $tc) {
            if (!is_array($tc) || !isset($tc['function']['name'])) {
                throw new LlmSchemaException('Malformed OpenAI tool_call entry.');
            }
            $argsRaw = $tc['function']['arguments'] ?? '{}';
            $args = is_array($argsRaw) ? $argsRaw : json_decode((string)$argsRaw, true);
            if (!is_array($args)) { throw new LlmSchemaException('Invalid JSON inside OpenAI tool_call arguments.'); }
            $toolCalls[] = ['id' => (string)($tc['id'] ?? ''), 'name' => (string)$tc['function']['name'], 'arguments' => $args];
        }
        $usage = (array)($data['usage'] ?? []);
        return new LlmResponse(
            driver: 'openai',
            modelId: (string)($data['model'] ?? $modelId),
            content: (string)($msg['content'] ?? ''),
            toolCalls: $toolCalls,
            finishReason: (string)($data['choices'][0]['finish_reason'] ?? 'stop'),
            inputTokens: (int)($usage['prompt_tokens'] ?? 0),
            outputTokens: (int)($usage['completion_tokens'] ?? 0),
            latencyMs: $latencyMs
        );
    }
}
