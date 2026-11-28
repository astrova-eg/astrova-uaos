<?php

declare(strict_types=1);

namespace UniversalAgentOS\Llm;

use UniversalAgentOS\Exceptions\LlmAuthException;
use UniversalAgentOS\Exceptions\LlmConfigurationException;
use UniversalAgentOS\Exceptions\LlmProviderException;
use UniversalAgentOS\Exceptions\LlmRateLimitException;
use UniversalAgentOS\Exceptions\LlmTimeoutException;
use UniversalAgentOS\Exceptions\LlmTransientException;

/**
 * Classifies HTTP failures and enforces bounded exponential jittered retries exclusively on transient states (REM-B-01).
 */
final class LlmRetryPolicy
{
    public const MAX_RETRY_AFTER_MS = 30000;

    /** @var \Closure(int):void */
    private readonly \Closure $sleeper;
    /** @var array<int, int> */
    private array $recordedDelaysMs = [];

    public function __construct(?callable $sleeper = null)
    {
        $this->sleeper = $sleeper !== null ? $sleeper(...) : static function (int $ms): void {
            if ($ms > 0) {
                usleep($ms * 1000);
            }
        };
    }

    public function isRetryableStatus(int $status): bool
    {
        return in_array($status, [429, 500, 502, 503, 504], true);
    }

    public function mapTerminalException(int $status, string $redactedMessage): LlmProviderException
    {
        return match (true) {
            in_array($status, [401, 403], true) => new LlmAuthException("LLM auth denied (HTTP {$status}): {$redactedMessage}"),
            in_array($status, [400, 404, 422], true) => new LlmConfigurationException("LLM client request error (HTTP {$status}): {$redactedMessage}"),
            $status === 429 => new LlmRateLimitException("LLM rate limit exhausted (HTTP 429): {$redactedMessage}"),
            $status === 0 => new LlmTimeoutException("LLM request failed or timed out: {$redactedMessage}"),
            default => new LlmTransientException("LLM transient upstream failure (HTTP {$status}): {$redactedMessage}"),
        };
    }

    public function backoff(int $attempt, ?string $retryAfterHeader = null): int
    {
        $delayMs = $this->computeDelayMs($attempt, $retryAfterHeader);
        $this->recordedDelaysMs[] = $delayMs;
        ($this->sleeper)($delayMs);
        return $delayMs;
    }

    public function computeDelayMs(int $attempt, ?string $retryAfterHeader = null): int
    {
        if ($retryAfterHeader !== null && is_numeric(trim($retryAfterHeader))) {
            return min(self::MAX_RETRY_AFTER_MS, max(0, (int)((float)trim($retryAfterHeader) * 1000)));
        }
        $cap = min(self::MAX_RETRY_AFTER_MS, 1000 * (2 ** max(0, $attempt)));
        return random_int(0, $cap);
    }

    /** @return array<int, int> */
    public function getRecordedDelaysMs(): array { return $this->recordedDelaysMs; }
}
