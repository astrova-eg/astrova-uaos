<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Command;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\ProcessRunnerInterface;
use UniversalAgentOS\DTO\ProcessExecutionResult;
use UniversalAgentOS\DTO\ValidatedCommand;
use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Isolated non-shell child process runner with pre-spawn SHA-256 verification and Job-Object timeout kill (REM-E-01).
 */
final class ProcessRunner implements ProcessRunnerInterface
{
    private string $win32LauncherPath;
    /** @var array<string, array<int, int>> */
    private array $activeTaskPids = [];

    public function __construct(
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly ExecutableIntegrityVerifier $integrity = new ExecutableIntegrityVerifier(),
        ?string $win32LauncherPath = null
    ) {
        $this->win32LauncherPath = $win32LauncherPath
            ?? (dirname(__DIR__, 3) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'win32' . DIRECTORY_SEPARATOR . 'uaos-proc-launch.exe');
    }

    public function run(ValidatedCommand $command, int $timeoutMs = 30000, ?string $taskId = null): ProcessExecutionResult
    {
        $this->integrity->assertMatchesSha256($command->executablePath, $command->executableSha256);
        $res = PHP_OS_FAMILY === 'Windows' && is_file($this->win32LauncherPath)
            ? $this->runViaWin32Launcher($command, $timeoutMs, $taskId)
            : $this->runDirectNonShell($command, $timeoutMs, $taskId);

        $this->auditWriter->appendEvent($taskId ?? 'PROCESS-EXEC', 'PROCESS_EXECUTED', [
            'rule_id' => $command->ruleId, 'exit_code' => $res->exitCode,
            'timed_out' => $res->timedOut, 'duration_ms' => $res->durationMs, 'pid' => $res->pid,
        ]);
        return $res;
    }

    public function terminateTaskProcesses(string $taskId): int
    {
        $killed = 0;
        foreach ($this->activeTaskPids[$taskId] ?? [] as $pid) {
            if ($pid <= 0) { continue; }
            if (PHP_OS_FAMILY === 'Windows') {
                @exec("taskkill /F /T /PID {$pid} 2>NUL", $o, $rc);
                if ($rc === 0) { $killed++; }
            } elseif (function_exists('posix_kill')) {
                if (@posix_kill($pid, 9)) { $killed++; }
            }
        }
        unset($this->activeTaskPids[$taskId]);
        return $killed;
    }

    private function runViaWin32Launcher(ValidatedCommand $cmd, int $timeoutMs, ?string $taskId): ProcessExecutionResult
    {
        $payload = json_encode([
            'executable' => $cmd->executablePath, 'argv' => $cmd->argv, 'cwd' => $cmd->workingDirectory,
            'env' => $cmd->allowedEnv, 'timeout_ms' => $timeoutMs, 'restricted' => true,
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $proc = proc_open([$this->win32LauncherPath], [0 => ['pipe', 'rb'], 1 => ['pipe', 'wb'], 2 => ['pipe', 'wb']], $pipes, $cmd->workingDirectory, null, ['bypass_shell' => true]);
        if (!is_resource($proc)) {
            throw new GovernanceViolationException('Failed spawning uaos-proc-launch.exe.');
        }
        fwrite($pipes[0], $payload);
        fclose($pipes[0]);
        $out = (string)stream_get_contents($pipes[1]);
        $err = (string)stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($proc);

        $data = json_decode(trim($out), true);
        if (!is_array($data) || !($data['ok'] ?? false)) {
            throw new GovernanceViolationException('Win32 isolated process launch failed: ' . ($data['error'] ?? $err));
        }
        $pid = isset($data['pid']) ? (int)$data['pid'] : null;
        if ($taskId !== null && $pid !== null) {
            $this->activeTaskPids[$taskId][] = $pid;
        }
        $timedOut = (bool)($data['timed_out'] ?? false);
        return new ProcessExecutionResult(
            (int)($data['exit_code'] ?? 1),
            (string)base64_decode((string)($data['stdout_b64'] ?? ''), true),
            (string)base64_decode((string)($data['stderr_b64'] ?? ''), true),
            (int)($data['duration_ms'] ?? 0),
            $timedOut,
            $timedOut ? 'PROCESS_TIMEOUT' : null,
            $pid
        );
    }

    private function runDirectNonShell(ValidatedCommand $cmd, int $timeoutMs, ?string $taskId): ProcessExecutionResult
    {
        $start = microtime(true);
        $proc = proc_open($cmd->argv, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $cmd->workingDirectory, $cmd->allowedEnv, ['bypass_shell' => true]);
        if (!is_resource($proc)) {
            throw new GovernanceViolationException('Failed spawning isolated child process.');
        }
        fclose($pipes[0]);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);
        $status = proc_get_status($proc);
        $pid = (int)($status['pid'] ?? 0);
        if ($taskId !== null && $pid > 0) { $this->activeTaskPids[$taskId][] = $pid; }

        $stdout = ''; $stderr = ''; $timedOut = false;
        $deadline = $start + ($timeoutMs / 1000.0);
        while (true) {
            $stdout .= (string)stream_get_contents($pipes[1]);
            $stderr .= (string)stream_get_contents($pipes[2]);
            $st = proc_get_status($proc);
            if (!$st['running']) {
                $exit = (int)$st['exitcode'];
                break;
            }
            if (microtime(true) >= $deadline) {
                $timedOut = true;
                if ($pid > 0) {
                    PHP_OS_FAMILY === 'Windows' ? @exec("taskkill /F /T /PID {$pid} 2>NUL") : @proc_terminate($proc, 9);
                }
                $exit = 124;
                break;
            }
            usleep(10000);
        }
        $stdout .= (string)stream_get_contents($pipes[1]);
        $stderr .= (string)stream_get_contents($pipes[2]);
        fclose($pipes[1]); fclose($pipes[2]); proc_close($proc);
        return new ProcessExecutionResult($exit, $stdout, $stderr, (int)round((microtime(true) - $start) * 1000), $timedOut, $timedOut ? 'PROCESS_TIMEOUT' : null, $pid ?: null);
    }
}
