<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Gates;

use UniversalAgentOS\Contracts\Gate4VerifierInterface;
use UniversalAgentOS\Exceptions\Gate4VerificationException;
use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Response;

/**
 * Verifies Ed25519 signature envelopes and replay nonces bound to exact Gate 4 operations (REM-D-03).
 */
final class Gate4SignatureVerifier
{
    public function __construct(private readonly Gate4VerifierInterface $gate4Verifier)
    {
    }

    public function verifyBoundApproval(Gate4Request $request, ?string $gate4TokenJson): Gate4Response
    {
        if ($gate4TokenJson === null || trim($gate4TokenJson) === '') {
            throw new Gate4VerificationException('Gate 4 Ed25519 authorization token is missing.');
        }
        $response = $this->gate4Verifier->verifyToken($gate4TokenJson, $request);
        if (!$response->cleared) {
            throw new Gate4VerificationException('Gate 4 verification rejected: ' . $response->reason);
        }
        return $response;
    }
}
