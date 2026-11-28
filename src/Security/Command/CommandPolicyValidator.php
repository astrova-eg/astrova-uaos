<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Command;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\CommandPolicyInterface;
use UniversalAgentOS\Contracts\Gate4VerifierInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\PathValidatorInterface;
use UniversalAgentOS\DTO\ValidatedCommand;
use UniversalAgentOS\Exceptions\Gate4VerificationException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Security\Gate4Request;

/**
 * Declarative command policy validator enforcing Authority, PathValidator, SHA-256 pinning, and COMMAND_MUTATE Gate 4 (REM-E-01).
 */
final class CommandPolicyValidator implements CommandPolicyInterface
{
    private const BLOCKED = ['cmd', 'powershell', 'pwsh', 'sh', 'bash', 'zsh', 'dash', 'ksh', 'node', 'nodejs', 'npx', 'python', 'python3', 'py', 'perl', 'ruby', 'cscript', 'wscript', 'mshta', 'curl', 'wget', 'irm', 'iwr', 'certutil', 'bitsadmin', 'rm', 'del', 'rd', 'rmdir', 'erase', 'unlink', 'format', 'diskpart', 'fdisk', 'mkfs', 'dd', 'shutdown', 'reboot', 'taskkill', 'chmod'];

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly PathValidatorInterface $pathValidator,
        private readonly AuthorityPolicyInterface $authorityPolicy,
        private readonly Gate4VerifierInterface $gate4Verifier,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly CommandTokenizer $tokenizer = new CommandTokenizer(),
        private readonly ExecutableIntegrityVerifier $integrity = new ExecutableIntegrityVerifier()
    ) {
    }

    public function evaluate(string|array $command, string $workingDirectory, string $agentId, string $runId, ?string $gate4TokenJson = null): ValidatedCommand
    {
        $tokens = $this->tokenizer->parseAndValidate($command);
        $exeInfo = $this->integrity->verifyExecutable($tokens[0], $this->pathResolver->getProjectRootDir());
        $exe = $exeInfo['name'];
        if ($exe === '' || in_array($exe, self::BLOCKED, true)) {
            throw new GovernanceViolationException("Command executable '{$exe}' blocked fail-closed.");
        }
        $this->authorityPolicy->authorizeCommand($agentId, $exe, $runId);
        $cwdCanonical = $this->pathValidator->validatePath($workingDirectory, true);
        $rule = $this->matchRule($exe, array_slice($tokens, 1));
        $launch = $this->integrity->resolveLaunchTarget($exeInfo, $tokens, $this->pathResolver->getProjectRootDir());
        $pinnedArgv = $launch['argv'];
        $cmdString = is_array($command) ? implode(' ', $tokens) : $command;
        $cmdHash = hash('sha256', $cmdString);
        $nonce = null;

        if ($rule['mutating']) {
            if ($gate4TokenJson === null || trim($gate4TokenJson) === '') {
                throw new GovernanceViolationException("Mutating command '{$exe} {$rule['sub']}' requires COMMAND_MUTATE Gate 4 clearance.");
            }
            $req = new Gate4Request(basename($this->pathResolver->getProjectRootDir()), $this->pathResolver->getProjectRootDir(), 'COMMAND-' . strtoupper($exe), 10, 10, 'COMMAND_MUTATE', [$cwdCanonical]);
            $resp = $this->gate4Verifier->verifyToken($gate4TokenJson, $req);
            $decoded = json_decode((string)$resp->tokenRaw, true);
            $opDetails = is_array($decoded) ? (array)($decoded['operation_details'] ?? []) : [];
            $this->assertCommandGate4Parity($opDetails, $exeInfo, $tokens, $pinnedArgv, $cwdCanonical, $cmdHash);
            $nonce = $resp->nonce;
        }

        $validated = new ValidatedCommand($launch['path'], $launch['sha256'], $pinnedArgv, $cwdCanonical, $rule['mutating'], $cmdHash, $rule['rule_id'], $this->minimalEnv($exe), $rule['operands'], $nonce);
        $this->auditWriter->appendEvent($runId, 'COMMAND_POLICY_EVALUATED', ['agent_id' => $agentId, 'rule_id' => $rule['rule_id'], 'exe_sha256' => $exeInfo['sha256'], 'mutating' => $rule['mutating']]);
        return $validated;
    }

    public function isDangerous(string|array $command): bool
    {
        try {
            $tokens = $this->tokenizer->parseAndValidate($command);
            $base = strtolower((string)preg_replace('/\.(exe|cmd|bat|phar)$/i', '', basename(str_replace('\\', '/', $tokens[0]))));
            if ($base === '' || in_array($base, self::BLOCKED, true)) { return true; }
            $this->matchRule($base, array_slice($tokens, 1));
            return false;
        } catch (GovernanceViolationException) {
            return true;
        }
    }

    /** @return array<int, string> */
    public function tokenize(string|array $command): array { return $this->tokenizer->parseAndValidate($command); }

    /** @param array<int, string> $args @return array{sub: string, mutating: bool, rule_id: string, operands: array<int, string>} */
    private function matchRule(string $exe, array $args): array
    {
        $sub = strtolower($args[0] ?? '');
        $rest = array_slice($args, 1);
        if ($exe === 'php') {
            if ($sub === '-v' && $rest === []) { return ['sub' => '-v', 'mutating' => false, 'rule_id' => 'PHP_VERSION', 'operands' => []]; }
            if ($sub === '-l' && count($rest) === 1) { return ['sub' => '-l', 'mutating' => false, 'rule_id' => 'PHP_LINT', 'operands' => [$this->pathValidator->validatePath($rest[0], true)]]; }
            if ($sub === 'artisan' && ($rest[0] ?? '') === 'migrate') {
                foreach (array_slice($rest, 1) as $f) { if (!in_array($f, ['--force', '--step', '--pretend', '--no-interaction'], true)) { throw new GovernanceViolationException("Disallowed artisan migrate flag '{$f}'."); } }
                return ['sub' => 'artisan migrate', 'mutating' => true, 'rule_id' => 'PHP_ARTISAN_MIGRATE', 'operands' => []];
            }
            throw new GovernanceViolationException('PHP invocation outside -v / -l / artisan migrate rejected.');
        }
        if ($exe === 'git') {
            if (in_array($sub, ['status', 'diff', 'log'], true)) {
                foreach ($rest as $a) { if (str_starts_with($a, '--exec') || str_starts_with($a, '--git-dir') || $a === '-c' || str_starts_with($a, '--output')) { throw new GovernanceViolationException("Unsafe git read flag '{$a}'."); } }
                return ['sub' => $sub, 'mutating' => false, 'rule_id' => 'GIT_READ_' . strtoupper($sub), 'operands' => []];
            }
            if ($sub === 'push') {
                foreach ($rest as $a) { if (in_array(strtolower($a), ['--force', '--force-with-lease', '-f', '--delete'], true) || str_starts_with($a, '+') || str_starts_with($a, ':')) { throw new GovernanceViolationException("Destructive git push flag '{$a}' blocked."); } }
                return ['sub' => 'push', 'mutating' => true, 'rule_id' => 'GIT_PUSH', 'operands' => []];
            }
            throw new GovernanceViolationException("Git subcommand '{$sub}' rejected.");
        }
        if ($exe === 'composer') {
            if ($sub === 'validate') {
                foreach ($rest as $a) { if (!in_array($a, ['--strict', '--no-check-all', '--no-check-publish', '--no-interaction', '-q', '--quiet'], true)) { throw new GovernanceViolationException("Unsafe composer validate flag '{$a}'."); } }
                return ['sub' => 'validate', 'mutating' => false, 'rule_id' => 'COMPOSER_VALIDATE', 'operands' => []];
            }
            if (in_array($sub, ['require', 'update', 'install'], true)) { return ['sub' => $sub, 'mutating' => true, 'rule_id' => 'COMPOSER_' . strtoupper($sub), 'operands' => []]; }
            throw new GovernanceViolationException("Composer subcommand '{$sub}' rejected.");
        }
        throw new GovernanceViolationException("Unallowlisted command executable '{$exe}' rejected fail-closed.");
    }

    /** @param array<string, mixed> $details @param array{name: string, path: string, sha256: string} $exe @param array<int, string> $rawTokens @param array<int, string> $pinnedArgv */
    private function assertCommandGate4Parity(array $details, array $exe, array $rawTokens, array $pinnedArgv, string $cwd, string $cmdHash): void
    {
        $tokExe = strtolower(str_replace('\\', '/', (string)($details['executable_canonical_path'] ?? '')));
        $tokSha = strtolower((string)($details['executable_sha256'] ?? ''));
        $tokArgv = (array)($details['argv'] ?? []);
        $tokCwd = strtolower(str_replace('\\', '/', (string)($details['cwd_canonical'] ?? '')));
        $tokCmdHash = strtolower((string)($details['command_hash'] ?? ''));
        if ($tokExe !== strtolower(str_replace('\\', '/', $exe['path'])) || !hash_equals(strtolower($exe['sha256']), $tokSha)) {
            throw new Gate4VerificationException('COMMAND_MUTATE executable path or SHA-256 mismatch.');
        }
        if ($tokArgv !== $rawTokens && $tokArgv !== $pinnedArgv) { throw new Gate4VerificationException('COMMAND_MUTATE argv mismatch.'); }
        if ($tokCwd !== strtolower(str_replace('\\', '/', $cwd)) || !hash_equals($cmdHash, $tokCmdHash)) {
            throw new Gate4VerificationException('COMMAND_MUTATE working directory or command hash mismatch.');
        }
    }

    /** @return array<string, string> */
    private function minimalEnv(string $exe = ''): array
    {
        $env = $exe === 'composer' ? ['COMPOSER_HOME' => sys_get_temp_dir()] : [];
        foreach (['SystemRoot', 'SYSTEMDRIVE', 'COMSPEC', 'WINDIR', 'PATH', 'TMP', 'TEMP'] as $k) {
            $v = getenv($k);
            if (is_string($v) && $v !== '') { $env[$k] = $v; }
        }
        return $env;
    }
}
