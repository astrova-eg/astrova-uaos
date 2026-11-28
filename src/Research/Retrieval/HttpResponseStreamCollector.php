<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Retrieval;

/**
 * Bounded per-hop HTTP header and body streaming collector enforcing OOM limits and cooperative cancel (REM-H-07).
 */
final class HttpResponseStreamCollector
{
    public const ABORT_BODY_LIMIT = 'ABORT_BODY_LIMIT';
    public const ABORT_HEADER_LIMIT = 'ABORT_HEADER_LIMIT';
    public const ABORT_CANCELLED = 'ABORT_CANCELLED';

    /** @var array<string, string> */
    private array $headers = [];
    /** @var array<int, string> */
    private array $bodyChunks = [];
    private int $headerBytes = 0;
    private int $bodyBytes = 0;
    private ?string $abortReason = null;
    private bool $interim1xx = false;
    /** @var \Closure():bool|null */
    private readonly ?\Closure $shouldAbort;

    public function __construct(
        private readonly int $maxBodyBytes,
        private readonly int $maxHeaderBytes = 16384,
        ?callable $shouldAbort = null
    ) {
        $this->shouldAbort = $shouldAbort !== null ? $shouldAbort(...) : null;
    }

    public function consumeHeaderLine(string $line): int
    {
        if ($this->abortReason !== null || $this->checkAbortCallback()) {
            return 0;
        }
        $len = strlen($line);
        $this->headerBytes += $len;
        if ($this->headerBytes > $this->maxHeaderBytes) {
            $this->abortReason = self::ABORT_HEADER_LIMIT;
            return 0;
        }
        $trimmed = trim($line);
        if ($trimmed === '') {
            $this->interim1xx = false;
            return $len;
        }
        if (preg_match('/^HTTP\/\S+\s+1\d{2}\b/i', $trimmed) === 1) {
            $this->headers = [];
            $this->interim1xx = true;
            return $len;
        }
        if (preg_match('/^HTTP\/\S+\s+\d{3}\b/i', $trimmed) === 1) {
            $this->headers = [];
            $this->interim1xx = false;
            return $len;
        }
        if (!$this->interim1xx && str_contains($line, ':')) {
            [$name, $val] = explode(':', $line, 2);
            $k = strtolower(trim($name));
            if ($k !== '') {
                $this->headers[$k] = trim($val);
            }
        }
        return $len;
    }

    public function consumeBodyChunk(string $chunk): int
    {
        if ($this->abortReason !== null || $this->checkAbortCallback()) {
            return 0;
        }
        $len = strlen($chunk);
        if (($this->bodyBytes + $len) > $this->maxBodyBytes) {
            $this->abortReason = self::ABORT_BODY_LIMIT;
            $this->releaseBuffers();
            return 0;
        }
        $this->bodyChunks[] = $chunk;
        $this->bodyBytes += $len;
        return $len;
    }

    public function checkProgressCancel(): int
    {
        return ($this->abortReason !== null || $this->checkAbortCallback()) ? 1 : 0;
    }

    public function getAbortReason(): ?string { return $this->abortReason; }
    /** @return array<string, string> */
    public function getHeaders(): array { return $this->headers; }
    public function getHeaderBytes(): int { return $this->headerBytes; }
    public function getBodyBytes(): int { return $this->bodyBytes; }

    public function takeBody(): string
    {
        $out = implode('', $this->bodyChunks);
        $this->bodyChunks = [];
        return $out;
    }

    public function releaseBuffers(): void
    {
        $this->bodyChunks = [];
    }

    private function checkAbortCallback(): bool
    {
        if ($this->shouldAbort !== null && ($this->shouldAbort)()) {
            $this->abortReason = self::ABORT_CANCELLED;
            $this->releaseBuffers();
            return true;
        }
        return false;
    }
}
