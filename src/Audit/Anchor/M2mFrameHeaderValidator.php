<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit\Anchor;

use stdClass;
use UniversalAgentOS\DTO\M2mIpcFrameHeader;
use UniversalAgentOS\DTO\M2mKeyring;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Exceptions\KeyConfigurationException;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Validates UAOS-M2M-IPC-V1 and UAOS-M2M-IPC-RESP-V1 header schema, clock bounds, and HMAC tags.
 */
final class M2mFrameHeaderValidator
{
    public const SKEW_SECONDS = 30;
    public const MAX_REQUEST_TTL = 60;
    public const MAX_RESPONSE_TTL = 30;

    public function __construct(
        private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec()
    ) {
    }

    public function hydrateAndVerifyHmac(
        stdClass $obj,
        M2mKeyring $keyring,
        string $expectedVersion,
        string $expectedChannel,
        int $nowUtc
    ): M2mIpcFrameHeader {
        $nonceKey = $expectedVersion === M2mIpcFrameHeader::VERSION_RESPONSE ? 'response_nonce' : 'nonce';
        $required = [
            'version', 'channel', 'project_hash', 'project_sha256', 'op', 'key_id',
            'request_id', $nonceKey, 'issued_at_utc', 'expires_at_utc',
            'payload_byte_length', 'payload_sha256', 'hmac_sha256',
        ];
        foreach ($required as $field) {
            if (!isset($obj->{$field})) {
                throw new AuditTamperException("Missing IPC header field '{$field}'.");
            }
        }

        $maxTtl = $expectedVersion === M2mIpcFrameHeader::VERSION_RESPONSE
            ? self::MAX_RESPONSE_TTL
            : self::MAX_REQUEST_TTL;
        if ((string)$obj->version !== $expectedVersion
            || (string)$obj->channel !== $expectedChannel
            || (string)$obj->project_hash !== $keyring->projectHash
            || !hash_equals($keyring->projectSha256, (string)$obj->project_sha256)) {
            throw new AuditTamperException('IPC channel or project identity mismatch.');
        }

        $issued = (int)$obj->issued_at_utc;
        $expires = (int)$obj->expires_at_utc;
        if ($issued > $nowUtc + self::SKEW_SECONDS || $nowUtc > $expires || ($expires - $issued) > $maxTtl) {
            throw new AuditTamperException('IPC header timestamp expired or clock skew exceeded.');
        }

        $slot = $keyring->findVerifiableSlot((string)$obj->key_id, $nowUtc);
        if ($slot === null) {
            throw new KeyConfigurationException(
                "M2M key_id '{$obj->key_id}' compromised, unknown, or retired.",
                KeyConfigurationException::CODE_KEY_COMPROMISED
            );
        }

        $header = new M2mIpcFrameHeader(
            $expectedVersion,
            $expectedChannel,
            (string)$obj->project_hash,
            (string)$obj->project_sha256,
            (string)$obj->op,
            (string)$obj->key_id,
            (string)$obj->request_id,
            (string)$obj->{$nonceKey},
            $issued,
            $expires,
            (int)$obj->payload_byte_length,
            (string)$obj->payload_sha256,
            (string)$obj->hmac_sha256,
            isset($obj->sender_role) ? (string)$obj->sender_role : null,
            isset($obj->target_role) ? (string)$obj->target_role : null,
            isset($obj->request_nonce_echo) ? (string)$obj->request_nonce_echo : null,
            isset($obj->status) ? (string)$obj->status : null
        );

        $preimage = $expectedVersion . "\n" . $this->codec->encodeObjectMap($header->toUnsignedArray());
        $expectedHmac = hash_hmac('sha256', $preimage, $slot->secretRawBytes);
        if (!hash_equals($expectedHmac, $header->hmacSha256)) {
            throw new AuditTamperException('IPC frame HMAC verification failed.');
        }

        return $header;
    }
}
