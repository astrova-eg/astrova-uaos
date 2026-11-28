<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Signed 2-segment IPC frame header for UAOS-M2M-IPC-V1 and UAOS-M2M-IPC-RESP-V1 (Section 13.3).
 */
readonly class M2mIpcFrameHeader
{
    public const VERSION_REQUEST = 'UAOS-M2M-IPC-V1';
    public const VERSION_RESPONSE = 'UAOS-M2M-IPC-RESP-V1';

    public function __construct(
        public string $version,
        public string $channel,
        public string $projectHash,
        public string $projectSha256,
        public string $op,
        public string $keyId,
        public string $requestId,
        public string $nonce,
        public int $issuedAtUtc,
        public int $expiresAtUtc,
        public int $payloadByteLength,
        public string $payloadSha256,
        public string $hmacSha256,
        public ?string $senderRole = null,
        public ?string $targetRole = null,
        public ?string $requestNonceEcho = null,
        public ?string $status = null
    ) {
    }

    /**
     * Converts header fields without HMAC tag into canonical array order for signing/verification.
     *
     * @return array<string, mixed>
     */
    public function toUnsignedArray(): array
    {
        $base = [
            'version' => $this->version,
            'channel' => $this->channel,
            'project_hash' => $this->projectHash,
            'project_sha256' => $this->projectSha256,
            'op' => $this->op,
            'key_id' => $this->keyId,
            'request_id' => $this->requestId,
            'issued_at_utc' => $this->issuedAtUtc,
            'expires_at_utc' => $this->expiresAtUtc,
            'payload_byte_length' => $this->payloadByteLength,
            'payload_sha256' => $this->payloadSha256,
        ];

        if ($this->version === self::VERSION_RESPONSE) {
            $base['request_nonce_echo'] = $this->requestNonceEcho ?? '';
            $base['response_nonce'] = $this->nonce;
            $base['status'] = $this->status ?? 'OK';
            return $base;
        }

        $base['sender_role'] = $this->senderRole ?? '';
        $base['target_role'] = $this->targetRole ?? '';
        $base['nonce'] = $this->nonce;

        return $base;
    }
}
