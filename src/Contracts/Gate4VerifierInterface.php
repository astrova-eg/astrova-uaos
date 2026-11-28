<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Response;

/**
 * Gate 4 asymmetric cryptographic human authorization verification engine.
 * Token issuance is strictly external and prohibited inside runtime interfaces.
 */
interface Gate4VerifierInterface
{
    /**
     * Verifies a raw Gate 4 Ed25519 authorization token against request context and prereq hashes.
     *
     * @param string $tokenJson Raw JSON string or file path containing token
     * @param Gate4Request $request Authoritative request context
     * @return Gate4Response Clearance decision
     * @throws \UniversalAgentOS\Exceptions\Gate4VerificationException If verification fails
     */
    public function verifyToken(string $tokenJson, Gate4Request $request): Gate4Response;

    /**
     * Recalculates cryptographic SHA-256 hashes of prerequisite artifacts.
     *
     * @param array<string, string> $prerequisitePaths Map of artifact key => relative file path
     * @return array<string, string> Map of artifact key => sha256 hash
     */
    public function computeArtifactHashes(array $prerequisitePaths): array;
}
