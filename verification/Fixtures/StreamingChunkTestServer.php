<?php

declare(strict_types=1);

namespace UniversalAgentOS\Verification\Fixtures;

/**
 * Ephemeral loopback chunked HTTP server tracking wire bytes sent before peer abort (REM-H-09).
 */
final class StreamingChunkTestServer
{
    /** @var resource|null */
    private mixed $proc = null;
    private string $statsFile;
    private int $port = 0;

    public function __construct(?string $statsFile = null)
    {
        $this->statsFile = $statsFile ?? (sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_http_srv_' . bin2hex(random_bytes(4)) . '.json');
    }

    public function start(): int
    {
        if (is_file($this->statsFile)) { @unlink($this->statsFile); }
        $cmd = [PHP_BINARY, __FILE__, '--serve-worker', $this->statsFile];
        $spec = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = proc_open($cmd, $spec, $pipes, dirname(__DIR__, 2), null, ['bypass_shell' => true]);
        if (!is_resource($proc)) { throw new \RuntimeException('Failed spawning StreamingChunkTestServer worker.'); }
        $this->proc = $proc;
        fclose($pipes[0]);
        stream_set_timeout($pipes[1], 5);
        $line = fgets($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        if (!is_string($line) || !preg_match('/^PORT=(\d+)/', trim($line), $m)) {
            $this->stop();
            throw new \RuntimeException('StreamingChunkTestServer failed reporting bound port: ' . (string)$line);
        }
        return $this->port = (int)$m[1];
    }

    public function url(string $path): string { return "http://127.0.0.1:{$this->port}{$path}"; }

    /** @return array<int, array<string, mixed>> */
    public function readStats(int $minEntries = 0, int $timeoutMs = 1500): array
    {
        $deadline = microtime(true) + ($timeoutMs / 1000.0);
        do {
            $rows = [];
            if (is_file($this->statsFile)) {
                $raw = trim((string)@file_get_contents($this->statsFile));
                if ($raw !== '') {
                    $rows = array_values(array_filter(array_map(static fn (string $l): ?array => is_array($d = json_decode($l, true)) ? $d : null, explode("\n", $raw))));
                }
            }
            if (count($rows) >= $minEntries) {
                return $rows;
            }
            usleep(10000);
        } while (microtime(true) < $deadline);
        return $rows;
    }

    public function stop(): void
    {
        if (is_resource($this->proc)) {
            @proc_terminate($this->proc);
            @proc_close($this->proc);
            $this->proc = null;
        }
        if (is_file($this->statsFile)) { @unlink($this->statsFile); }
    }

    public static function runWorker(string $statsFile): void
    {
        $srv = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if (!is_resource($srv)) { fwrite(STDERR, "Bind failed: {$errstr}\n"); exit(1); }
        $name = (string)stream_socket_get_name($srv, false);
        $port = (int)substr($name, (int)strrpos($name, ':') + 1);
        fwrite(STDOUT, "PORT={$port}\n");
        fflush(STDOUT);

        $deadline = time() + 60;
        while (time() < $deadline) {
            $conn = @stream_socket_accept($srv, 1);
            if (!is_resource($conn)) { continue; }
            self::handleConnection($conn, $port, $statsFile);
            @fclose($conn);
        }
        @fclose($srv);
    }

    /** @param resource $conn */
    private static function handleConnection($conn, int $port, string $statsFile): void
    {
        stream_set_timeout($conn, 2);
        $reqLine = fgets($conn);
        while (($line = fgets($conn)) !== false && trim($line) !== '') {}
        $path = is_string($reqLine) && preg_match('/^[A-Z]+\s+([^\s]+)/', $reqLine, $m) ? $m[1] : '/';
        $sent = 0; $aborted = false;

        $writeChunk = static function (string $data) use ($conn, &$sent, &$aborted): bool {
            $len = strlen($data);
            $offset = 0;
            while ($offset < $len) {
                $r = [$conn]; $w = null; $e = null;
                if (@stream_select($r, $w, $e, 0, 0) === 1 && @feof($conn)) { $aborted = true; return false; }
                $wBytes = @fwrite($conn, substr($data, $offset));
                if ($wBytes === false || $wBytes === 0) { $aborted = true; return false; }
                $sent += $wBytes; $offset += $wBytes;
                @fflush($conn);
            }
            return true;
        };

        if ($path === '/oversize-body') {
            $writeChunk("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n");
            $chunk = str_repeat('X', 16384);
            for ($i = 0; $i < 640; $i++) { if (!$writeChunk($chunk)) { break; } usleep(2000); }
        } elseif ($path === '/exact-with-headers') {
            $hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 32768\r\n" . str_repeat("X-Pad: " . str_repeat('H', 500) . "\r\n", 16) . "Connection: close\r\n\r\n";
            $writeChunk($hdr);
            $writeChunk(str_repeat('E', 32768));
        } elseif ($path === '/oversize-headers') {
            $writeChunk("HTTP/1.1 200 OK\r\n");
            for ($i = 0; $i < 32; $i++) { if (!$writeChunk("X-Oversize-{$i}: " . str_repeat('Z', 1000) . "\r\n")) { break; } }
            $writeChunk("\r\nOK");
        } elseif ($path === '/redirect-to-oversize') {
            $writeChunk("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{$port}/oversize-body\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        } elseif ($path === '/redirect-to-blocked-port') {
            $writeChunk("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9999/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        } elseif ($path === '/slow-trickle') {
            $writeChunk("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n");
            for ($i = 0; $i < 80; $i++) { if (!$writeChunk('t')) { break; } usleep(50000); }
        } else {
            $writeChunk("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
        }

        @file_put_contents($statsFile, json_encode(['path' => $path, 'bytes_sent' => $sent, 'aborted' => $aborted]) . "\n", FILE_APPEND | LOCK_EX);
    }
}

if (PHP_SAPI === 'cli' && ($argv[1] ?? '') === '--serve-worker' && isset($argv[2])) {
    StreamingChunkTestServer::runWorker((string)$argv[2]);
}
