<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

/**
 * Pre-write content safety inspector rejecting secrets, private keys, polyglots, and oversized blobs.
 */
interface PreWriteContentGuardInterface
{
    /**
     * @throws \UniversalAgentOS\Exceptions\GovernanceViolationException
     */
    public function assertSafeContent(string $relativePath, string $bytes): void;
}
