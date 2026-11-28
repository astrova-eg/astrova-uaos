<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

class NonceStoreUnavailableException extends AgentOSException
{
    public function __construct(
        string $message = '',
        public readonly string $errorCode = 'NONCE_STORE_UNAVAILABLE',
        int $code = 0,
        ?\Throwable $previous = null
    ) {
        parent::__construct($message, $code, $previous);
    }
}
