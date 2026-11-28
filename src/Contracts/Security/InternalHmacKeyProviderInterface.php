<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts\Security;

use UniversalAgentOS\DTO\M2mKeyring;

/**
 * Machine-local M2M_INTEGRITY symmetric IPC keyring provider (strictly forbidden for Gate 4).
 */
interface InternalHmacKeyProviderInterface
{
    public function getKeyring(string $channel): M2mKeyring;

    public function loadForRole(string $role, string $channel): M2mKeyring;
}
