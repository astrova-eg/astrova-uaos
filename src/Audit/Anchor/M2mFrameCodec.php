<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit\Anchor;

use stdClass;
use UniversalAgentOS\DTO\M2mIpcEnvelope;
use UniversalAgentOS\DTO\M2mIpcFrameHeader;
use UniversalAgentOS\DTO\M2mKeyring;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Exceptions\KeyConfigurationException;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Binary-safe 2-segment UAOS-M2M-IPC-V1 frame codec authenticating headers prior to body decode (B-03).
 */
final class M2mFrameCodec
{
    public const MAX_HEADER_BYTES = 16384;
    public const MAX_BODY_BYTES = 1048576;
    public const MAX_TOTAL_FRAME = 1064968;

    private M2mFrameHeaderValidator $headerValidator;

    public function __construct(
        private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec(),
        ?M2mFrameHeaderValidator $headerValidator = null
    ) {
        $this->headerValidator = $headerValidator ?? new M2mFrameHeaderValidator($this->codec);
    }

    public function encodeRequestFrame(
        M2mKeyring $keyring,
        string $channel,
        string $op,
        string $senderRole,
        string $targetRole,
        string $requestId,
        string $nonce,
        string $bodyBytes,
        ?int $nowUtc = null,
        int $ttlSeconds = 30
    ): string {
        $extra = ['sender_role' => $senderRole, 'target_role' => $targetRole, 'nonce' => $nonce];
        $ttl = min($ttlSeconds, M2mFrameHeaderValidator::MAX_REQUEST_TTL);
        return $this->packSignedFrame($keyring, M2mIpcFrameHeader::VERSION_REQUEST, $channel, $op, $requestId, $extra, $bodyBytes, $ttl, $nowUtc);
    }

    public function encodeResponseFrame(
        M2mKeyring $keyring,
        M2mIpcFrameHeader $reqHeader,
        string $status,
        string $bodyBytes,
        string $responseNonce,
        ?int $nowUtc = null
    ): string {
        $extra = ['request_nonce_echo' => $reqHeader->nonce, 'response_nonce' => $responseNonce, 'status' => $status];
        return $this->packSignedFrame(
            $keyring,
            M2mIpcFrameHeader::VERSION_RESPONSE,
            $reqHeader->channel,
            $reqHeader->op,
            $reqHeader->requestId,
            $extra,
            $bodyBytes,
            M2mFrameHeaderValidator::MAX_RESPONSE_TTL,
            $nowUtc
        );
    }

    /** @return array{header: M2mIpcFrameHeader, body_bytes: string} */
    public function parseAndVerifyHeader(
        string $rawPacket,
        M2mKeyring $keyring,
        string $expectedVersion,
        string $expectedChannel,
        ?int $nowUtc = null
    ): array {
        if (strlen($rawPacket) < 8) {
            throw new AuditTamperException('IPC_FRAME_TRUNCATED: Missing length prefixes.');
        }
        $uTotal = unpack('N', substr($rawPacket, 0, 4));
        $uHdr = unpack('N', substr($rawPacket, 4, 4));
        $totalLen = (int)$uTotal[1];
        $hdrLen = (int)$uHdr[1];
        if ($totalLen > self::MAX_TOTAL_FRAME || $hdrLen > self::MAX_HEADER_BYTES) {
            throw new AuditTamperException('IPC_FRAME_OVERSIZED: Length prefix exceeds frame bounds.');
        }
        if ($hdrLen < 2 || $hdrLen > $totalLen - 4 || ($totalLen - 4 - $hdrLen) > self::MAX_BODY_BYTES || strlen($rawPacket) < 4 + $totalLen) {
            throw new AuditTamperException('IPC_FRAME_TRUNCATED: Invalid or incomplete frame stream.');
        }
        $headerObj = $this->codec->decode(substr($rawPacket, 8, $hdrLen));
        if (!$headerObj instanceof stdClass) {
            throw new AuditTamperException('Malformed IPC header object.');
        }
        $header = $this->headerValidator->hydrateAndVerifyHmac($headerObj, $keyring, $expectedVersion, $expectedChannel, $nowUtc ?? time());
        return ['header' => $header, 'body_bytes' => substr($rawPacket, 8 + $hdrLen, $totalLen - 4 - $hdrLen)];
    }

    /** @return array<string, mixed> */
    public function verifyAndDecodeBody(M2mIpcFrameHeader $header, string $bodyBytes): array
    {
        if (strlen($bodyBytes) !== $header->payloadByteLength || !hash_equals($header->payloadSha256, hash('sha256', $bodyBytes))) {
            throw new AuditTamperException('IPC payload_sha256 or byte length mismatch.');
        }
        if ($bodyBytes === '') {
            return [];
        }
        $decoded = json_decode($bodyBytes, true);
        if (!is_array($decoded)) {
            throw new AuditTamperException('Invalid UTF-8/JSON IPC body payload.');
        }
        return $decoded;
    }

    public function buildResponseEnvelope(M2mIpcFrameHeader $header, string $bodyBytes): M2mIpcEnvelope
    {
        return new M2mIpcEnvelope($header, $bodyBytes, $this->verifyAndDecodeBody($header, $bodyBytes));
    }

    /** @param array<string, mixed> $extra */
    private function packSignedFrame(M2mKeyring $kr, string $ver, string $chan, string $op, string $reqId, array $extra, string $bodyBytes, int $ttl, ?int $nowUtc): string
    {
        $now = $nowUtc ?? time();
        $slot = $kr->getActiveSlot();
        if ($slot === null || !$slot->isUsableAt($now)) {
            throw new KeyConfigurationException('No usable active M2M HMAC key slot.');
        }
        $bodyLen = strlen($bodyBytes);
        if ($bodyLen > self::MAX_BODY_BYTES) {
            throw new AuditTamperException('IPC_FRAME_OVERSIZED: Request body exceeds 1 MiB limit.');
        }
        $unsigned = array_merge($extra, [
            'version' => $ver, 'channel' => $chan, 'project_hash' => $kr->projectHash, 'project_sha256' => $kr->projectSha256,
            'op' => $op, 'key_id' => $slot->kid, 'request_id' => $reqId, 'issued_at_utc' => $now, 'expires_at_utc' => $now + $ttl,
            'payload_byte_length' => $bodyLen, 'payload_sha256' => hash('sha256', $bodyBytes),
        ]);
        $unsigned['hmac_sha256'] = hash_hmac('sha256', $ver . "\n" . $this->codec->encodeObjectMap($unsigned), $slot->secretRawBytes);
        $headerBytes = $this->codec->encodeObjectMap($unsigned);
        $hdrLen = strlen($headerBytes);
        if ($hdrLen > self::MAX_HEADER_BYTES) {
            throw new AuditTamperException('IPC_FRAME_OVERSIZED: Encoded header exceeds 16 KiB.');
        }
        return pack('N', 4 + $hdrLen + $bodyLen) . pack('N', $hdrLen) . $headerBytes . $bodyBytes;
    }
}
