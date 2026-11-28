<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

readonly class Win32SwapResult
{
    public function __construct(
        public bool $succeeded,
        public string $mechanism,
        public string $targetPath,
        public ?string $sha256,
        public int $win32ErrorCode = 0,
        public int $retries = 0,
        public ?string $errorCode = null,
        public ?string $message = null
    ) {
    }
}
