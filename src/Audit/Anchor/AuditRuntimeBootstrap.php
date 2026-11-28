<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit\Anchor;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Retrieval\HttpTransferExecutorInterface;
use UniversalAgentOS\Exceptions\AuditAnchorUnavailableException;
use UniversalAgentOS\Security\Keys\M2mHmacKeyProvider;

/**
 * Role-isolated bootstrap binding ONLY anchor/WORM/IPC deps for the uaos_audit service role (REM-F-02).
 */
final class AuditRuntimeBootstrap
{
    /**
     * @param array<int, string>|null $allowedCallerSids
     */
    public function createAnchorServer(
        PathResolverInterface $pathResolver,
        ?string $overrideAnchorsDir = null,
        ?string $overrideIpcSecretsDir = null,
        ?HttpTransferExecutorInterface $wormHttpExecutor = null,
        ?string $wormBaseUrl = null,
        ?array $allowedCallerSids = null
    ): AuditAnchorServer {
        $anchorsDir = $overrideAnchorsDir
            ?? ($pathResolver->getProgramDataProjectDir() . DIRECTORY_SEPARATOR . 'audit-anchors');
        $keyMetaFile = $anchorsDir . DIRECTORY_SEPARATOR . 'anchor-signing.json';
        if (!is_file($keyMetaFile)) {
            throw new AuditAnchorUnavailableException("Missing isolated SYSTEM_ANCHOR key file: {$keyMetaFile}");
        }

        $meta = json_decode((string)file_get_contents($keyMetaFile), true);
        if (!is_array($meta) || !isset($meta['key_id'], $meta['secret_key_b64'])) {
            throw new AuditAnchorUnavailableException('Malformed anchor-signing.json configuration.');
        }

        $secretBytes = base64_decode((string)$meta['secret_key_b64'], true);
        if (!is_string($secretBytes)) {
            throw new AuditAnchorUnavailableException('Invalid base64 anchor secret key.');
        }

        $ledger = new AnchorLedgerRepository($pathResolver, $anchorsDir . DIRECTORY_SEPARATOR . 'anchors.sqlite');
        $hmacProvider = new M2mHmacKeyProvider($pathResolver, $overrideIpcSecretsDir);
        $shipper = ($wormHttpExecutor !== null && $wormBaseUrl !== null)
            ? new WormReplicationShipper($ledger, $wormHttpExecutor, $wormBaseUrl, $pathResolver->getProjectHash())
            : null;

        return new AuditAnchorServer(
            $ledger,
            $hmacProvider,
            (string)$meta['key_id'],
            $secretBytes,
            new M2mFrameCodec(),
            new \UniversalAgentOS\Security\Canonical\CanonicalJsonCodec(),
            $shipper,
            $allowedCallerSids
        );
    }

    /**
     * Reads one [uint32_be sid_len][sid_bytes][request_frame] stdin packet from uaos-win32-pipe.exe.
     */
    public function handlePipeWorkerStdin(AuditAnchorServer $server): int
    {
        $in = fopen('php://stdin', 'rb');
        $out = fopen('php://stdout', 'wb');
        if ($in === false || $out === false) {
            return 2;
        }
        $sidLenBin = $this->readExactStream($in, 4);
        if (strlen($sidLenBin) !== 4) {
            return 2;
        }
        $sidLen = (int)unpack('N', $sidLenBin)[1];
        if ($sidLen <= 0 || $sidLen > 256) {
            return 3;
        }
        $callerSid = $this->readExactStream($in, $sidLen);
        $rawFrame = (string)stream_get_contents($in);

        try {
            $resp = $server->handleRawFrame($rawFrame, $callerSid);
            fwrite($out, $resp);
            fflush($out);
            return 0;
        } catch (\Throwable $e) {
            $errJson = (string)json_encode(['error' => $e->getMessage()], JSON_UNESCAPED_SLASHES);
            fwrite($out, pack('N', strlen($errJson)) . $errJson);
            fflush($out);
            return 0;
        }
    }

    /** @param resource $stream */
    private function readExactStream($stream, int $bytes): string
    {
        $buf = '';
        while (strlen($buf) < $bytes && !feof($stream)) {
            $chunk = fread($stream, $bytes - strlen($buf));
            if ($chunk === false || $chunk === '') {
                break;
            }
            $buf .= $chunk;
        }
        return $buf;
    }
}
