<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Retrieval;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\Retrieval\CurlRuntimeProbeInterface;
use UniversalAgentOS\Contracts\Retrieval\HttpTransferExecutorInterface;
use UniversalAgentOS\DTO\HttpTransferRequest;
use UniversalAgentOS\DTO\HttpTransferResponse;
use UniversalAgentOS\Exceptions\RetrievalSecurityException;

/**
 * Streaming size-enforced IP-pinned single-hop HTTP client executor using WRITEFUNCTION/HEADERFUNCTION (REM-H-07 / REM-H-08).
 */
final class HttpClientCurlExecutor implements HttpTransferExecutorInterface
{
    public function __construct(
        private readonly CurlRuntimeProbeInterface $curlProbe = new LiveCurlRuntimeProbe(),
        private readonly ?AuditLogWriterInterface $auditWriter = null
    ) {
    }

    public function execute(HttpTransferRequest $request, ?callable $shouldAbort = null): HttpTransferResponse
    {
        if (!$this->curlProbe->isAvailable()) {
            throw new RetrievalSecurityException('ext-curl is required for outbound HTTPS requests.');
        }
        $ch = @curl_init($request->url);
        if ($ch === false) {
            throw new RetrievalSecurityException("Failed to initialize cURL session for '{$request->url}'.");
        }

        $collector = new HttpResponseStreamCollector($request->maxBodyBytes, $request->maxHeaderBytes, $shouldAbort);
        $formattedHeaders = [];
        foreach ($request->headers as $k => $v) {
            if (!preg_match('/[\r\n\0]/', (string)$k . (string)$v)) {
                $formattedHeaders[] = "{$k}: {$v}";
            }
        }

        $opts = [
            CURLOPT_CUSTOMREQUEST => strtoupper($request->method),
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_CONNECTTIMEOUT_MS => max(500, $request->connectTimeoutMs),
            CURLOPT_TIMEOUT_MS => max(1000, $request->requestTimeoutMs),
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => $formattedHeaders,
            CURLOPT_HEADERFUNCTION => static fn ($curl, string $line): int => $collector->consumeHeaderLine($line),
            CURLOPT_WRITEFUNCTION => static fn ($curl, string $chunk): int => $collector->consumeBodyChunk($chunk),
            CURLOPT_NOPROGRESS => false,
            CURLOPT_XFERINFOFUNCTION => static fn (): int => $collector->checkProgressCancel(),
        ];
        if (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTP') && defined('CURLPROTO_HTTPS')) {
            $opts[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }
        if ($request->body !== null) {
            $opts[CURLOPT_POSTFIELDS] = $request->body;
        }
        if ($request->pinnedResolveEntries !== [] && defined('CURLOPT_RESOLVE')) {
            $opts[CURLOPT_RESOLVE] = $request->pinnedResolveEntries;
        }

        try {
            curl_setopt_array($ch, $opts);
            $ok = curl_exec($ch);
            $errno = curl_errno($ch);
            $err = curl_error($ch);
            $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $effective = (string)(curl_getinfo($ch, CURLINFO_EFFECTIVE_URL) ?: $request->url);
        } finally {
            curl_close($ch);
        }

        $abort = $collector->getAbortReason();
        if ($abort !== null) {
            $collector->releaseBuffers();
            $this->auditAbort($abort, $request->url);
            $msg = match ($abort) {
                HttpResponseStreamCollector::ABORT_HEADER_LIMIT => "HTTP response headers exceeded {$request->maxHeaderBytes} byte limit for '{$request->url}'.",
                HttpResponseStreamCollector::ABORT_BODY_LIMIT => "HTTP response size exceeded {$request->maxBodyBytes} byte limit targeting '{$request->url}'.",
                default => "HTTP transfer cancelled for '{$request->url}'.",
            };
            throw new RetrievalSecurityException($msg);
        }
        if ($ok === false && $errno !== 0) {
            $collector->releaseBuffers();
            throw new RetrievalSecurityException("HTTP transport error ({$errno}) targeting '{$request->url}': {$err}");
        }

        return new HttpTransferResponse(
            statusCode: $status,
            headers: $collector->getHeaders(),
            body: $collector->takeBody(),
            receivedHeaderBytes: $collector->getHeaderBytes(),
            receivedBodyBytes: $collector->getBodyBytes(),
            effectiveUrl: $effective
        );
    }

    private function auditAbort(string $reason, string $url): void
    {
        if ($this->auditWriter === null) {
            return;
        }
        $safeUrl = (string)preg_replace('/([?&](?:key|token|api_key|secret)=)[^&]+/i', '$1[REDACTED]', $url);
        $this->auditWriter->appendEvent('HTTP-STREAM', 'HTTP_STREAM_ABORTED', ['reason' => $reason, 'url' => $safeUrl]);
    }
}
