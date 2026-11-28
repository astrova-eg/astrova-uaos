<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

/**
 * Raised when turn, request, token, or micro-USD session/daily ceilings are exceeded.
 */
class LlmBudgetExceededException extends LlmProviderException
{
    public const STATUS_BLOCKED = 'BLOCKED';
    public const CODE_LLM_BUDGET_EXCEEDED = 'LLM_BUDGET_EXCEEDED';
}
