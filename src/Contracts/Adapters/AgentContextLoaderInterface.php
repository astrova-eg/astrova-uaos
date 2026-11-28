<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts\Adapters;

use UniversalAgentOS\DTO\LoadedAgentContext;
use UniversalAgentOS\Runtime\TaskEnvelope;

/**
 * Loads and verifies authoritative agent specs, department charters, and allowlisted skills (REM-H-01).
 */
interface AgentContextLoaderInterface
{
    /**
     * @throws \UniversalAgentOS\Exceptions\AdapterException
     * @throws \UniversalAgentOS\Exceptions\AuthorizationDeniedException
     */
    public function loadContext(TaskEnvelope $task): LoadedAgentContext;
}
