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
 * Wire translator for Google Gemini generateContent API sending credentials strictly in headers (REM-B-01).
 */
final class GeminiAdapter implements LlmDriverAdapterInterface
{
    public function getDriverId(): string { return 'gemini'; }

    public function buildHttpRequest(LlmRequest $request, LlmEndpointConfig $config, string $bearerSecret): HttpTransferRequest
    {
        $sysParts = [];
        $contents = [];
        foreach ($request->messages as $m) {
            $role = (string)($m['role'] ?? 'user');
            if ($role === 'system') {
                $sysParts[] = ['text' => (string)($m['content'] ?? '')];
            } else {
                $contents[] = ['role' => $role === 'assistant' ? 'model' : 'user', 'parts' => [['text' => (string)($m['content'] ?? '')]]];
            }
        }
        $payload = ['contents' => $contents, 'generationConfig' => ['maxOutputTokens' => $request->maxOutputTokens, 'temperature' => $request->temperature]];
        if ($sysParts !== []) { $payload['systemInstruction'] = ['parts' => $sysParts]; }
        if ($request->tools !== []) { $payload['tools'] = $request->tools; }

        return new HttpTransferRequest(
            method: 'POST',
            url: $config->endpointUrl,
            headers: ['x-goog-api-key' => $bearerSecret, 'Content-Type' => 'application/json', 'Accept' => 'application/json'],
            body: json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
            connectTimeoutMs: $config->connectTimeoutMs,
            requestTimeoutMs: $config->requestTimeoutMs
        );
    }

    public function parseHttpResponse(int $statusCode, string $body, string $modelId, int $latencyMs): LlmResponse
    {
        $data = json_decode($body, true);
        if (!is_array($data) || !isset($data['candidates'][0]['content']['parts']) || !is_array($data['candidates'][0]['content']['parts'])) {
            throw new LlmSchemaException('Gemini response missing candidates[0].content.parts schema.');
        }
        $texts = [];
        $toolCalls = [];
        foreach ($data['candidates'][0]['content']['parts'] as $idx => $part) {
            if (!is_array($part)) { continue; }
            if (isset($part['text'])) { $texts[] = (string)$part['text']; }
            if (isset($part['functionCall'])) {
                if (!is_array($part['functionCall']) || !isset($part['functionCall']['name'])) {
                    throw new LlmSchemaException('Malformed Gemini functionCall part.');
                }
                $toolCalls[] = ['id' => 'gem_' . $idx, 'name' => (string)$part['functionCall']['name'], 'arguments' => (array)($part['functionCall']['args'] ?? [])];
            }
        }
        $usage = (array)($data['usageMetadata'] ?? []);
        return new LlmResponse(
            driver: 'gemini',
            modelId: $modelId,
            content: implode("\n", $texts),
            toolCalls: $toolCalls,
            finishReason: (string)($data['candidates'][0]['finishReason'] ?? 'STOP'),
            inputTokens: (int)($usage['promptTokenCount'] ?? 0),
            outputTokens: (int)($usage['candidatesTokenCount'] ?? 0),
            latencyMs: $latencyMs
        );
    }
}
