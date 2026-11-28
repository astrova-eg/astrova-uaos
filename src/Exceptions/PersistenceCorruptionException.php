<?php

declare(strict_types=1);

namespace UniversalAgentOS\Exceptions;

class PersistenceCorruptionException extends PersistenceException
{
    public function __construct(
        string $message = '',
        string $errorCode = 'HARD_LOCK',
        int $code = 0,
        ?\Throwable $previous = null
    ) {
        parent::__construct($message, $errorCode, $code, $previous);
    }
}
