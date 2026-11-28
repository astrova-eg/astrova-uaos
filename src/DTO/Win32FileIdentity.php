<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

readonly class Win32FileIdentity
{
    public function __construct(
        public string $canonicalPath,
        public bool $exists,
        public bool $isReparsePoint,
        public int $volumeSerialNumber,
        public int $fileIndexHigh,
        public int $fileIndexLow,
        public int $fileSize,
        public ?string $sha256,
        public int $osBuildNumber
    ) {
    }
}
