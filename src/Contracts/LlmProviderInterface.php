<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\LlmRequest;
use UniversalAgentOS\DTO\LlmResponse;

/**
 * Hardened LLM completion provider with retries, redaction, and allowlist enforcement (REM-B-01).
 */
interface LlmProviderInterface
{
    /**
     * @throws \UniversalAgentOS\Exceptions\LlmProviderException
     */
    public function complete(LlmRequest $request): LlmResponse;
}
