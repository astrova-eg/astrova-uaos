<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts\Adapters;

/**
 * Handles auditable cancellation and timeout termination with deterministic cleanup (REM-H-03).
 */
interface AdapterLifecycleTerminatorInterface
{
    /**
     * @throws \UniversalAgentOS\Exceptions\AdapterLifecycleException
     */
    public function terminateByCancellation(string $taskId, string $reason): void;

    /**
     * @throws \UniversalAgentOS\Exceptions\AdapterLifecycleException
     */
    public function terminateByTimeout(string $taskId, int $timeoutSeconds): void;
}
