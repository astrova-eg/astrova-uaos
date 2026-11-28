<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\RunStatus;
use UniversalAgentOS\DTO\RunSubmission;
use UniversalAgentOS\DTO\RunTicket;

/**
 * Dev submitter/CLI Named Pipe IPC client communicating with the isolated runner service.
 */
interface WindowsRunnerBridgeInterface
{
    public function submitRun(RunSubmission $submission): RunTicket;

    public function resumeGate4(string $runId, string $gate4TokenJson): RunStatus;

    public function pollStatus(string $runId): RunStatus;

    public function cancelRun(string $runId, string $reason): RunStatus;
}
