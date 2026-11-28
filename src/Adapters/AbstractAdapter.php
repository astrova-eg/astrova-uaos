<?php

declare(strict_types=1);

namespace UniversalAgentOS\Adapters;

use UniversalAgentOS\Adapters\Persistence\OutboxResultRecorder;
use UniversalAgentOS\Contracts\AdapterInterface;
use UniversalAgentOS\Contracts\Adapters\AdapterLifecycleTerminatorInterface;
use UniversalAgentOS\Contracts\Adapters\AgentContextLoaderInterface;
use UniversalAgentOS\Contracts\Adapters\Gate4ApprovalBrokerInterface;
use UniversalAgentOS\Contracts\HostCapabilityMap;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\ToolGatewayInterface;
use UniversalAgentOS\DTO\ResultRecordingReceipt;
use UniversalAgentOS\DTO\ResultRecordingStatus;
use UniversalAgentOS\Exceptions\AdapterLifecycleException;
use UniversalAgentOS\Exceptions\UnsupportedOperationException;
use UniversalAgentOS\Runtime\ExecutionResult;
use UniversalAgentOS\Runtime\PromptBuilder;
use UniversalAgentOS\Runtime\TaskEnvelope;
use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Response;

/**
 * Abstract base adapter enforcing verified AgentContextLoader persona loading and non-null ToolGateway (REM-H-01).
 */
abstract class AbstractAdapter implements AdapterInterface
{
    protected PromptBuilder $promptBuilder;

    public function __construct(
        protected PathResolverInterface $pathResolver,
        protected ToolGatewayInterface $toolGateway,
        protected AgentContextLoaderInterface $contextLoader,
        ?PromptBuilder $promptBuilder = null,
        protected ?Gate4ApprovalBrokerInterface $gate4Broker = null,
        protected ?OutboxResultRecorder $resultRecorder = null,
        protected ?AdapterLifecycleTerminatorInterface $lifecycleTerminator = null
    ) {
        $this->promptBuilder = $promptBuilder ?? new PromptBuilder($pathResolver);
    }

    abstract public function getAdapterId(): string;
    abstract public function getName(): string;
    abstract public function getCapabilities(): HostCapabilityMap;

    public function prepareContext(TaskEnvelope $task): string
    {
        $ctx = $this->contextLoader->loadContext($task);
        $skillMap = [];
        foreach ($ctx->allowedSkills as $skillId => $skillItem) {
            if (is_array($skillItem) && isset($skillItem['content'])) {
                $skillMap[(string)($skillItem['id'] ?? $skillId)] = (string)$skillItem['content'];
            } elseif (is_string($skillItem)) {
                $skillMap[(string)$skillId] = $skillItem;
            }
        }
        return $this->promptBuilder->buildPrompt($ctx->agentSpecMarkdown, $ctx->departmentCharterMarkdown, $task, $ctx->projectProfile, $skillMap);
    }

    public function executeTool(string $toolName, array $arguments): array
    {
        $agentId = trim((string)($arguments['agent_id'] ?? ''));
        $runId = trim((string)($arguments['run_id'] ?? ('ADAPTER-' . ($arguments['task_id'] ?? 'RUN'))));
        return match ($toolName) {
            'read_file' => ['content' => $this->toolGateway->readFile((string)($arguments['path'] ?? ''), (int)($arguments['offset'] ?? 0), isset($arguments['limit']) ? (int)$arguments['limit'] : null, $agentId, $runId)],
            'write_file' => $this->toolGateway->writeFile(
                (string)($arguments['path'] ?? ''),
                (string)($arguments['content'] ?? ''),
                isset($arguments['gate4_token']) ? (string)$arguments['gate4_token'] : null,
                isset($arguments['task_id']) ? (string)$arguments['task_id'] : null,
                $agentId,
                $runId
            ),
            'execute_shell' => $this->toolGateway->executeShell(
                (string)($arguments['command'] ?? ''),
                isset($arguments['working_directory']) ? (string)$arguments['working_directory'] : null,
                isset($arguments['gate4_token']) ? (string)$arguments['gate4_token'] : null,
                $agentId,
                $runId
            ),
            default => throw new UnsupportedOperationException("Unsupported tool operation: {$toolName}"),
        };
    }

    public function requestGate4Approval(Gate4Request $request): Gate4Response
    {
        if ($this->gate4Broker === null) {
            return Gate4Response::rejected('Gate4ApprovalBroker not configured for out-of-band human authorization.');
        }
        return $this->gate4Broker->submitAndVerify($request);
    }

    public function recordResult(ExecutionResult $result): ResultRecordingReceipt
    {
        if ($this->resultRecorder === null) {
            $runId = trim((string)($result->telemetry['run_id'] ?? ('RUN-' . $result->taskId)));
            return new ResultRecordingReceipt(ResultRecordingStatus::PERSISTENCE_FAILED, $runId, $result->taskId, null, '', hash('sha256', $result->output), recordedAtUtc: gmdate('Y-m-d\TH:i:s\Z'), failureReasonCode: 'OUTBOX_RECORDER_NOT_CONFIGURED');
        }
        return $this->resultRecorder->record($result);
    }

    public function handleCancellation(string $taskId, string $reason): void
    {
        if ($this->lifecycleTerminator === null) {
            throw new AdapterLifecycleException('AdapterLifecycleTerminatorInterface not configured for cancellation.');
        }
        $this->lifecycleTerminator->terminateByCancellation($taskId, $reason);
    }

    public function handleTimeout(string $taskId, int $timeoutSeconds): void
    {
        if ($this->lifecycleTerminator === null) {
            throw new AdapterLifecycleException('AdapterLifecycleTerminatorInterface not configured for timeout termination.');
        }
        $this->lifecycleTerminator->terminateByTimeout($taskId, $timeoutSeconds);
    }
}
