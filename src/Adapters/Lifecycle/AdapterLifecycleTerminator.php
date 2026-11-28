<?php

declare(strict_types=1);

namespace UniversalAgentOS\Adapters\Lifecycle;

use Throwable;
use UniversalAgentOS\Contracts\Adapters\AdapterLifecycleTerminatorInterface;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\ExecutionSessionInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\ProcessRunnerInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\Exceptions\AdapterLifecycleException;

/**
 * Shared parametric cancellation/timeout terminator enforcing session abort, child kill,
 * staging cleanup, idempotency, atomic DB state transition, and immutable audit trail (REM-H-03).
 */
final class AdapterLifecycleTerminator implements AdapterLifecycleTerminatorInterface
{
    private const TERMINAL_STATES = ['CANCELLED', 'FAILED_TIMEOUT', 'CLOSED_VERIFIED', 'COMPLETED', 'SUCCESS'];

    public function __construct(
        private readonly TaskRunRepositoryInterface $taskRuns,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly PathResolverInterface $pathResolver,
        private readonly ?ExecutionSessionInterface $session = null,
        private readonly ?ProcessRunnerInterface $processRunner = null
    ) {
    }

    public function terminateByCancellation(string $taskId, string $reason): void
    {
        $this->terminate(new TerminationRequest($taskId, TerminationRequest::MODE_CANCELLED, $reason, 0));
    }

    public function terminateByTimeout(string $taskId, int $timeoutSeconds): void
    {
        $this->terminate(new TerminationRequest(
            $taskId,
            TerminationRequest::MODE_FAILED_TIMEOUT,
            "Execution exceeded hard timeout of {$timeoutSeconds}s",
            $timeoutSeconds
        ));
    }

    public function terminate(TerminationRequest $req): void
    {
        $run = $this->taskRuns->findLatestRunByTaskId($req->taskId);
        $runId = $run?->runId ?? ('TERM-' . (preg_replace('/[^A-Za-z0-9_.\-]/', '_', $req->taskId) ?: 'TASK'));

        if ($run !== null && in_array($run->status, self::TERMINAL_STATES, true)) {
            $this->auditWriter->appendEvent($runId, 'LIFECYCLE_TERMINATION_DUPLICATE_IGNORED', [
                'task_id' => $req->taskId,
                'existing_status' => $run->status,
                'requested_mode' => $req->mode,
                'reason' => $req->reason,
            ]);
            return;
        }

        $errors = [];
        try {
            $this->session?->requestAbort($req->taskId, $req->mode, $req->reason);
            $this->session?->markCancelled($req->reason);
        } catch (Throwable $e) {
            $errors[] = 'session_abort: ' . $e->getMessage();
        }

        $killed = 0;
        try {
            $killed = $this->processRunner?->terminateTaskProcesses($req->taskId) ?? 0;
        } catch (Throwable $e) {
            $errors[] = 'process_teardown: ' . $e->getMessage();
        }

        $cleanedStaging = $this->cleanupStagingFiles($req->taskId, $errors);

        if ($run !== null) {
            try {
                $summary = $req->reason . ($errors !== [] ? ' [CleanupErrors: ' . implode('; ', $errors) . ']' : '');
                $this->taskRuns->transitionRunStatus($run->runId, $run->status, $req->mode, $run->stage, $summary);
            } catch (Throwable $e) {
                $errors[] = 'db_transition: ' . $e->getMessage();
            }
        }

        $this->auditWriter->appendEvent($runId, 'LIFECYCLE_' . $req->mode, [
            'task_id' => $req->taskId,
            'mode' => $req->mode,
            'reason' => $req->reason,
            'timeout_seconds' => $req->timeoutSeconds,
            'processes_terminated' => $killed,
            'staging_files_cleaned' => $cleanedStaging,
            'cleanup_errors' => $errors,
        ]);

        if ($errors !== []) {
            throw new AdapterLifecycleException(
                "Task '{$req->taskId}' transitioned to {$req->mode} with cleanup errors: " . implode('; ', $errors)
            );
        }
    }

    /** @param array<int, string> $errors */
    private function cleanupStagingFiles(string $taskId, array &$errors): int
    {
        $cleaned = 0;
        $safeTask = preg_replace('/[^A-Za-z0-9_.\-]/', '_', $taskId) ?: $taskId;
        $roots = [$this->pathResolver->getProjectStateDir(), $this->pathResolver->getProjectRootDir()];
        foreach (array_unique($roots) as $dir) {
            if (!is_dir($dir)) { continue; }
            foreach (glob($dir . DIRECTORY_SEPARATOR . '*.uaos_tmp_*') ?: [] as $tmpFile) {
                $name = basename($tmpFile);
                if (str_contains($name, $safeTask) || str_contains($name, $taskId)) {
                    if (@unlink($tmpFile)) {
                        $cleaned++;
                    } else {
                        $errors[] = "unlink_failed: {$name}";
                    }
                }
            }
        }
        return $cleaned;
    }
}
