<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts\Retrieval;

use UniversalAgentOS\DTO\HttpTransferRequest;
use UniversalAgentOS\DTO\HttpTransferResponse;

/**
 * Streaming outbound HTTP executor enforcing header/body bounds and cancellation (REM-H-07 / REM-H-08).
 */
interface HttpTransferExecutorInterface
{
    /**
     * @param callable():bool|null $shouldAbort Optional cooperative abort callback polled during transfer
     * @throws \UniversalAgentOS\Exceptions\RetrievalSecurityException
     */
    public function execute(
        HttpTransferRequest $request,
        ?callable $shouldAbort = null
    ): HttpTransferResponse;
}
