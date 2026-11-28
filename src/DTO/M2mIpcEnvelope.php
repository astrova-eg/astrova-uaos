<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Verified 2-segment IPC frame envelope carrying authenticated header and digested body bytes.
 */
readonly class M2mIpcEnvelope
{
    /**
     * @param array<string, mixed> $decodedBody
     */
    public function __construct(
        public M2mIpcFrameHeader $header,
        public string $rawBodyBytes,
        public array $decodedBody,
        public ?string $verifiedCallerSid = null
    ) {
    }
}
