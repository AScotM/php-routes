#!/usr/bin/php
<?php

declare(strict_types=1);

if (!defined('AF_INET')) {
    define('AF_INET', 2);
}
if (!defined('AF_INET6')) {
    define('AF_INET6', 10);
}
if (!defined('SOCKET_READ_TIMEOUT')) {
    define('SOCKET_READ_TIMEOUT', 5);
}
if (!defined('JSON_INVALID_UTF8_SUBSTITUTE')) {
    define('JSON_INVALID_UTF8_SUBSTITUTE', 128);
}

const IPV4_HEX_LENGTH = 8;
const IPV6_HEX_LENGTH = 32;
const MIN_PORT = 1;
const MAX_PORT = 65535;
const MIN_INTERVAL = 1;
const MAX_INTERVAL = 3600;
const MIN_CIDR_IPV4 = 0;
const MAX_CIDR_IPV4 = 32;
const MIN_CIDR_IPV6 = 0;
const MAX_CIDR_IPV6 = 128;

const TCP_STATES = [
    '01' => "ESTABLISHED",
    '02' => "SYN_SENT",
    '03' => "SYN_RECV",
    '04' => "FIN_WAIT1",
    '05' => "FIN_WAIT2",
    '06' => "TIME_WAIT",
    '07' => "CLOSE",
    '08' => "CLOSE_WAIT",
    '09' => "LAST_ACK",
    '0A' => "LISTEN",
    '0B' => "CLOSING",
    '0C' => "NEW_SYN_RECV",
];

const COLORS = [
    'LISTEN' => "\033[32m",
    'ESTABLISHED' => "\033[36m",
    'TIME_WAIT' => "\033[33m",
    'CLOSE_WAIT' => "\033[31m",
    'FIN_WAIT1' => "\033[35m",
    'FIN_WAIT2' => "\033[35m",
    'SYN_RECV' => "\033[34m",
    'LAST_ACK' => "\033[31m",
    'CLOSING' => "\033[33m",
    'reset' => "\033[0m"
];

class SecurityException extends RuntimeException
{
}

final class Security
{
    public static function sanitizeOutput($data): string
    {
        if (is_resource($data)) {
            return '[resource]';
        }

        $value = (string) $data;
        $value = preg_replace('/[\x00-\x1F\x7F]/', '?', $value) ?? '';
        return preg_replace('/[\x{0080}-\x{009F}\x{202A}-\x{202E}\x{2066}-\x{2069}]/u', '?', $value) ?? preg_replace('/[^\x20-\x7E]/', '?', $value) ?? '';
    }

    public static function validatePath(string $path): bool
    {
        $normalizedPath = self::normalizePath($path);

        if (!str_starts_with($normalizedPath, '/proc/')) {
            Logger::debug("Path validation failed: $normalizedPath is not under /proc");
            return false;
        }

        if ($path !== $normalizedPath && (str_contains($path, '..') || str_contains($path, '//'))) {
            Logger::debug("Path traversal attempt detected: $path -> $normalizedPath");
            return false;
        }

        if (str_contains($normalizedPath, '/../') || str_contains($normalizedPath, '/./')) {
            Logger::debug("Path traversal attempt detected in normalized path: $normalizedPath");
            return false;
        }

        $allowedPatterns = [
            '#^/proc/net/(tcp|tcp6|udp|udp6|raw|raw6|unix)$#',
            '#^/proc/\d+$#',
            '#^/proc/\d+/(comm|status|cmdline|exe|fd|net|fdinfo)$#',
            '#^/proc/\d+/fd/\d+$#',
            '#^/proc/version$#',
            '#^/proc/self$#'
        ];

        foreach ($allowedPatterns as $pattern) {
            if (preg_match($pattern, $normalizedPath)) {
                return true;
            }
        }

        Logger::debug("Path validation failed: $normalizedPath does not match allowed patterns");
        return false;
    }

    private static function normalizePath(string $path): string
    {
        $path = trim($path);
        if ($path === '') {
            return '/';
        }

        if ($path[0] !== '/') {
            $path = '/' . $path;
        }

        $parts = explode('/', $path);
        $result = [];

        foreach ($parts as $part) {
            if ($part === '' || $part === '.') {
                continue;
            }
            if ($part === '..') {
                if (empty($result)) {
                    continue;
                }
                if (end($result) === 'proc') {
                    throw new SecurityException("Path traversal attempt detected in: $path");
                }
                array_pop($result);
                continue;
            }
            $result[] = $part;
        }

        return '/' . implode('/', $result);
    }

    public static function validateProcFilesystem(): void
    {
        if (!is_dir('/proc')) {
            throw new RuntimeException("/proc directory does not exist or is not accessible");
        }

        if (!is_readable('/proc/self') && !is_readable('/proc/version')) {
            throw new RuntimeException("/proc does not appear to be a valid proc filesystem");
        }
    }

    public static function validateInteger($value, ?int $min = null, ?int $max = null): int
    {
        $validated = filter_var($value, FILTER_VALIDATE_INT);
        if ($validated === false) {
            throw new InvalidArgumentException("Value must be an integer");
        }

        if ($min !== null && $validated < $min) {
            throw new InvalidArgumentException("Value must be at least $min");
        }
        if ($max !== null && $validated > $max) {
            throw new InvalidArgumentException("Value must be at most $max");
        }

        return $validated;
    }

    public static function validatePid(int $pid): bool
    {
        $maxPid = Config::get('max_pid', 4194304);
        return $pid > 0 && $pid <= $maxPid;
    }

    public static function createTempFile(string $prefix, ?string $directory = null): string
    {
        $directory = $directory ?: sys_get_temp_dir();
        if (!is_dir($directory) || !is_writable($directory)) {
            throw new RuntimeException('Temporary file directory is unavailable');
        }
        $tempFile = tempnam($directory, $prefix);
        if ($tempFile === false) {
            throw new RuntimeException("Failed to create temporary file");
        }
        if (realpath(dirname($tempFile)) !== realpath($directory)) {
            @unlink($tempFile);
            throw new RuntimeException('Temporary file was created outside the requested directory');
        }
        TempFileRegistry::register($tempFile);
        return $tempFile;
    }
}

final class Config
{
    private static array $config = [];
    private static array $defaults = [
        'refresh_interval' => 2,
        'max_display_processes' => 10,
        'process_cache_ttl' => 5,
        'connection_cache_ttl' => 1,
        'colors_enabled' => true,
        'max_history' => 1000,
        'rate_limit_requests' => 100,
        'rate_limit_window' => 60,
        'max_cache_size' => 10000,
        'max_connections_per_scan' => 50000,
        'socket_read_timeout' => 5,
        'enable_process_scan' => true,
        'log_level' => 'INFO',
        'max_file_size' => 10485760,
        'memory_warning_threshold' => 268435456,
        'memory_critical_threshold' => 402653184,
        'max_pid' => 4194304,
        'max_cache_entries' => 10000,
        'max_process_scan_time' => 30,
        'process_scan_cooldown' => 2,
        'max_inodes_to_scan' => 100000,
        'max_watch_connections' => 100000,
        'cache_rebuild_lock_timeout' => 30,
        'process_cache_cleanup_interval' => 300,
    ];

    public static function validate(): void
    {
        foreach (self::$defaults as $key => $defaultValue) {
            $value = self::get($key);
            $expectedType = gettype($defaultValue);
            $actualType = gettype($value);

            if ($expectedType !== $actualType) {
                throw new RuntimeException("Config '$key' validation failed: expected $expectedType, got $actualType");
            }

            if (str_contains($key, 'threshold') || str_contains($key, 'max_') || str_contains($key, 'limit')) {
                if ($value < 0) {
                    throw new RuntimeException("Config '$key' must be positive");
                }
            }
        }
    }

    public static function get(string $key, $default = null)
    {
        $envKey = 'TCP_MONITOR_' . strtoupper($key);

        if (getenv($envKey) !== false && !isset($_ENV[$envKey])) {
            return self::castValue(getenv($envKey), $key);
        }
        if (isset($_ENV[$envKey])) {
            return self::castValue($_ENV[$envKey], $key);
        }

        return self::$config[$key] ?? self::$defaults[$key] ?? $default;
    }

    public static function set(string $key, $value): void
    {
        if (isset(self::$defaults[$key])) {
            $value = self::castValue($value, $key);
        }
        self::$config[$key] = $value;
    }

    private static function castValue($value, string $key)
    {
        if (!isset(self::$defaults[$key])) {
            return $value;
        }

        $default = self::$defaults[$key];
        $type = gettype($default);

        return match($type) {
            'integer' => (int)$value,
            'boolean' => filter_var($value, FILTER_VALIDATE_BOOLEAN),
            'double' => (float)$value,
            'string' => (string)$value,
            default => $value,
        };
    }

    public static function loadFromFile(string $file): void
    {
        if (!is_file($file) || !is_readable($file)) {
            throw new RuntimeException("Config file not found or not readable: $file");
        }

        $content = file_get_contents($file, false, null, 1048577);
        if ($content !== false && strlen($content) > 1048576) {
            throw new RuntimeException('Input file exceeds 1 MiB');
        }
        if ($content === false) {
            throw new RuntimeException("Cannot read config file: $file");
        }

        $config = json_decode($content, true, 512, JSON_THROW_ON_ERROR);

        if (!is_array($config)) {
            throw new RuntimeException("Invalid JSON structure in config file");
        }

        if (empty($config)) {
            Logger::warning("Config file is empty or contains no valid settings");
            return;
        }

        foreach ($config as $key => $value) {
            if (isset(self::$defaults[$key])) {
                $expectedType = gettype(self::$defaults[$key]);
                $actualType = gettype($value);

                if ($expectedType !== $actualType) {
                    throw new RuntimeException("Config '$key' expects type $expectedType, got $actualType");
                }

                if (str_contains($key, 'threshold') || str_contains($key, 'max_') || str_contains($key, 'limit')) {
                    if ($value < 0) {
                        throw new RuntimeException("Config '$key' must be positive");
                    }
                }
            }
        }

        self::$config = array_merge(self::$defaults, $config);
    }

    public static function loadFromEnv(): void
    {
        foreach ($_ENV as $key => $value) {
            if (str_starts_with($key, 'TCP_MONITOR_')) {
                $configKey = strtolower(substr($key, strlen('TCP_MONITOR_')));
                self::set($configKey, $value);
            }
        }
    }

    public static function loadFromEnvFile(string $file): void
    {
        if (!is_file($file) || !is_readable($file)) {
            throw new RuntimeException("Environment file not found: $file");
        }

        if (filesize($file) > 1048576) {
            throw new RuntimeException('Environment file exceeds 1 MiB');
        }
        $lines = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            throw new RuntimeException('Cannot read environment file');
        }
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }

            if (str_contains($line, '=')) {
                list($key, $value) = explode('=', $line, 2);
                $key = trim($key);
                $value = trim($value);

                if (str_starts_with($key, 'TCP_MONITOR_')) {
                    $_ENV[$key] = $value;
                }
            }
        }
    }

    public static function reload(): void
    {
        self::$config = [];
        self::loadFromEnv();
    }
}

final class RateLimiter
{
    private static array $requests = [];
    private static int $lastCleanup = 0;

    public static function checkLimit(): bool
    {
        $maxRequests = Config::get('rate_limit_requests', 100);
        $window = Config::get('rate_limit_window', 60);
        $now = time();

        if ($now - self::$lastCleanup > 5) {
            self::cleanupOldRequests($now, $window);
            self::$lastCleanup = $now;
        }

        if (count(self::$requests) >= $maxRequests) {
            return false;
        }

        self::$requests[] = $now;
        return true;
    }

    private static function cleanupOldRequests(int $now, int $window): void
    {
        self::$requests = array_filter(self::$requests, fn($time) => $time > $now - $window);
    }

    public static function getCurrentCount(): int
    {
        return count(self::$requests);
    }
}

final class PerformanceTracker
{
    private static float $startTime;
    private static int $memoryPeak = 0;
    private static int $operations = 0;
    private static array $memoryChecks = [];
    private static array $timers = [];
    private static bool $gcTriggered = false;
    private static int $lastCheck = 0;

    public static function start(): void
    {
        self::$startTime = microtime(true);
        self::$memoryPeak = memory_get_peak_usage(true);
        self::$lastCheck = time();
    }

    public static function recordOperation(string $type = 'general'): void
    {
        self::$operations++;

        $now = time();
        if ($now - self::$lastCheck >= 1) {
            self::checkMemoryUsage();
            self::$lastCheck = $now;
        }

        if (!isset(self::$timers[$type])) {
            self::$timers[$type] = ['count' => 0, 'time' => 0.0];
        }
        self::$timers[$type]['count']++;
    }

    public static function startTimer(string $name): void
    {
        self::$timers[$name] = ['start' => microtime(true)];
    }

    public static function stopTimer(string $name): void
    {
        if (isset(self::$timers[$name]['start'])) {
            $duration = microtime(true) - self::$timers[$name]['start'];
            if (!isset(self::$timers[$name]['total'])) {
                self::$timers[$name]['total'] = 0.0;
                self::$timers[$name]['count'] = 0;
            }
            self::$timers[$name]['total'] += $duration;
            self::$timers[$name]['count']++;
        }
    }

    public static function checkMemoryUsage(): void
    {
        $currentMemory = memory_get_usage(true);
        $peakMemory = memory_get_peak_usage(true);

        if ($peakMemory > self::$memoryPeak) {
            self::$memoryPeak = $peakMemory;
        }

        $memoryCriticalThreshold = Config::get('memory_critical_threshold', 384 * 1024 * 1024);
        $memoryWarningThreshold = Config::get('memory_warning_threshold', 256 * 1024 * 1024);

        if ($currentMemory > $memoryCriticalThreshold && !self::$gcTriggered) {
            Logger::error("Critical memory usage: " . round($currentMemory/1024/1024, 2) . "MB");
            gc_collect_cycles();
            self::$gcTriggered = true;
        } elseif ($currentMemory > $memoryWarningThreshold && !self::$gcTriggered) {
            Logger::warning("High memory usage: " . round($currentMemory/1024/1024, 2) . "MB");
        } elseif ($currentMemory <= $memoryWarningThreshold) {
            self::$gcTriggered = false;
        }

        self::$memoryChecks[] = [
            'timestamp' => microtime(true),
            'current' => $currentMemory,
            'peak' => $peakMemory
        ];

        if (count(self::$memoryChecks) > 100) {
            array_shift(self::$memoryChecks);
        }

        if ($currentMemory > 512 * 1024 * 1024) {
            Logger::fatal("Emergency shutdown due to memory usage: " . round($currentMemory/1024/1024, 2) . "MB");
            fwrite(STDERR, "Emergency shutdown: Memory usage too high\n");
            exit(1);
        }
    }

    public static function getMetrics(): array
    {
        $endTime = microtime(true);
        $metrics = [
            'execution_time' => round($endTime - self::$startTime, 4),
            'memory_peak_mb' => round(self::$memoryPeak / 1024 / 1024, 2),
            'operations' => self::$operations,
            'memory_checks' => count(self::$memoryChecks),
            'timestamp' => date('c')
        ];

        foreach (self::$timers as $name => $timer) {
            if (isset($timer['total'])) {
                $metrics['timers'][$name] = [
                    'total' => round($timer['total'], 4),
                    'count' => $timer['count'],
                    'average' => round($timer['total'] / $timer['count'], 4)
                ];
            }
        }

        return $metrics;
    }

    public static function reset(): void
    {
        self::$startTime = microtime(true);
        self::$operations = 0;
        self::$memoryChecks = [];
        self::$timers = [];
        self::$gcTriggered = false;
        self::$lastCheck = time();
    }
}

final class Logger
{
    private static ?string $logFile = null;
    private static string $logLevel = 'INFO';
    private static array $levels = ['DEBUG' => 0, 'INFO' => 1, 'WARNING' => 2, 'ERROR' => 3, 'FATAL' => 4];
    private static array $logBuffer = [];
    private const BUFFER_SIZE = 100;

    public static function setLogLevel(string $level): void
    {
        $level = strtoupper($level);
        if (isset(self::$levels[$level])) {
            self::$logLevel = $level;
        }
    }

    public static function log(string $message, string $level = 'INFO'): void
    {
        $level = strtoupper($level);

        if (!isset(self::$levels[$level]) || self::$levels[$level] < self::$levels[self::$logLevel]) {
            return;
        }

        $timestamp = date('Y-m-d H:i:s');
        $logEntry = sprintf("[%s] [%s] %s\n", $timestamp, $level, Security::sanitizeOutput(trim($message)));

        self::$logBuffer[] = $logEntry;

        if (count(self::$logBuffer) >= self::BUFFER_SIZE) {
            self::flushBuffer();
        }
    }

    public static function debug(string $message): void
    {
        self::log($message, 'DEBUG');
    }
    public static function info(string $message): void
    {
        self::log($message, 'INFO');
    }
    public static function warning(string $message): void
    {
        self::log($message, 'WARNING');
    }
    public static function error(string $message): void
    {
        self::log($message, 'ERROR');
    }
    public static function fatal(string $message): void
    {
        self::log($message, 'FATAL');
    }

    private static function flushBuffer(): void
    {
        if (empty(self::$logBuffer)) {
            return;
        }

        $logContent = implode('', self::$logBuffer);

        if (self::$logFile) {
            $fp = fopen(self::$logFile, 'a');
            if ($fp) {
                if (flock($fp, LOCK_EX)) {
                    fwrite($fp, $logContent);
                    flock($fp, LOCK_UN);
                }
                fclose($fp);
            } else {
                fwrite(STDERR, "Failed to write to log file: " . self::$logFile . "\n");
            }
        } else {
            fwrite(STDERR, $logContent);
        }

        self::$logBuffer = [];
    }

    public static function setLogFile(string $file): void
    {
        $dir = dirname($file);
        if (!is_dir($dir) || !is_writable($dir)) {
            throw new RuntimeException("Log directory is not writable: $dir");
        }
        self::$logFile = $file;
        self::flushBuffer();
    }

    public static function shutdown(): void
    {
        self::flushBuffer();
    }
}

final class ErrorHandler
{
    public static function handleFileRead(string $file): string
    {
        if (!Security::validatePath($file)) {
            throw new RuntimeException("Security violation: Invalid file path '$file'");
        }

        if (!is_file($file) || !is_readable($file)) {
            throw new RuntimeException("File $file does not exist or is not readable");
        }

        $fileSize = filesize($file);
        if ($fileSize === false) {
            throw new RuntimeException("Cannot determine size of file: $file");
        }

        $maxFileSize = Config::get('max_file_size', 10485760);
        if ($fileSize > $maxFileSize) {
            throw new RuntimeException("File $file is too large ($fileSize bytes)");
        }

        $content = file_get_contents($file, false, null, 1048577);
        if ($content !== false && strlen($content) > 1048576) {
            throw new RuntimeException('Input file exceeds 1 MiB');
        }
        if ($content === false) {
            $error = error_get_last();
            throw new RuntimeException("Failed to read $file: " . ($error['message'] ?? 'Unknown error'));
        }

        return $content;
    }

    public static function handle(Throwable $e, bool $verbose = false): void
    {
        $message = "Error: " . Security::sanitizeOutput($e->getMessage());
        fwrite(STDERR, $message . "\n");
        Logger::error($message);

        if ($verbose) {
            $details = sprintf("File: %s Line: %d",
                Security::sanitizeOutput($e->getFile()),
                $e->getLine()
            );
            fwrite(STDERR, $details . "\n");
            Logger::debug($details);

            if ($e->getPrevious()) {
                Logger::debug("Previous: " . $e->getPrevious()->getMessage());
            }
        }
    }

    public static function handleShutdown(): void
    {
        Logger::shutdown();
        TempFileRegistry::cleanup();

        $error = error_get_last();
        if ($error && in_array($error['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
            $message = sprintf("Fatal error: %s in %s on line %d",
                $error['message'],
                $error['file'],
                $error['line']
            );
            fwrite(STDERR, $message . "\n");
            Logger::fatal($message);

            ProcessCache::clearCache();
            ConnectionCache::clearCache();
            ConnectionHistory::clearHistory();
        }
    }
}

final class InputValidator
{
    public static function validatePort($port): int
    {
        return Security::validateInteger($port, MIN_PORT, MAX_PORT);
    }

    public static function validateIpFilter(string $filter): string
    {
        if (!self::isValidIpOrCidr($filter)) {
            throw new InvalidArgumentException("Invalid IP or CIDR notation: $filter");
        }
        return $filter;
    }

    private static function isValidIpOrCidr(string $input): bool
    {
        $input = trim($input);
        if ($input === '') {
            return false;
        }

        if (str_contains($input, '/')) {
            $parts = explode('/', $input, 2);
            if (count($parts) !== 2) {
                return false;
            }

            list($ip, $mask) = $parts;
            if ($mask === '' || !ctype_digit((string)$mask)) {
                return false;
            }

            $mask = (int)$mask;
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                return $mask >= MIN_CIDR_IPV4 && $mask <= MAX_CIDR_IPV4;
            }
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                return $mask >= MIN_CIDR_IPV6 && $mask <= MAX_CIDR_IPV6;
            }
            return false;
        }

        return filter_var($input, FILTER_VALIDATE_IP) !== false;
    }

    public static function validateInterval($interval): int
    {
        return Security::validateInteger($interval, MIN_INTERVAL, MAX_INTERVAL);
    }

    public static function validateOutputFile(string $file): string
    {
        $dir = dirname($file);
        if ($dir !== '' && !is_dir($dir)) {
            if (!mkdir($dir, 0755, true)) {
                throw new InvalidArgumentException("Cannot create output directory: $dir");
            }
        }

        if ($dir !== '' && !is_writable($dir)) {
            throw new InvalidArgumentException("Output directory is not writable: $dir");
        }

        return $file;
    }

    public static function validatePid($pid): int
    {
        $maxPid = Config::get('max_pid', 4194304);
        return Security::validateInteger($pid, 1, $maxPid);
    }
}

final class ProcessCache
{
    private static array $cache = [];
    private static int $lastBuild = 0;
    private static int $scanStartTime = 0;
    private static bool $building = false;
    private static ?array $connectionInodes = null;
    private static ?array $connectionInodeSet = null;
    private static int $hits = 0;
    private static int $misses = 0;
    private static int $lastScan = 0;
    private static int $lockAcquired = 0;
    private static $lockFp = null;
    private static int $lastCleanup = 0;

    public static function getProcessMap(): array
    {
        $now = time();
        $ttl = Config::get('process_cache_ttl', 5);
        $scanCooldown = Config::get('process_scan_cooldown', 2);
        $lockTimeout = Config::get('cache_rebuild_lock_timeout', 30);

        self::cleanupProcessCache();

        if (empty(self::$cache) || ($now - self::$lastBuild) > $ttl) {
            if ($now - self::$lastScan < $scanCooldown) {
                return self::$cache;
            }

            if (self::$building && ($now - self::$lockAcquired) < $lockTimeout) {
                Logger::debug("Cache is being rebuilt by another process, returning existing cache");
                return self::$cache ?: [];
            }

            if (self::isLockStale($lockTimeout)) {
                self::releaseLock();
            }

            self::$misses++;
            if (self::acquireLock($lockTimeout)) {
                try {
                    self::$cache = self::buildProcessMap();
                    self::$lastBuild = $now;
                    self::$lastScan = $now;
                    self::enforceCacheLimits();
                } finally {
                    self::releaseLock();
                }
            } else {
                Logger::debug("Could not acquire lock, returning existing cache");
                return self::$cache ?: [];
            }
        } else {
            self::$hits++;
        }

        return self::$cache;
    }

    private static function cleanupProcessCache(): void
    {
        $now = time();
        $cleanupInterval = Config::get('process_cache_cleanup_interval', 300);

        if ($now - self::$lastCleanup < $cleanupInterval) {
            return;
        }

        $maxCacheEntries = Config::get('max_cache_entries', 10000);
        if (count(self::$cache) > $maxCacheEntries) {
            self::$cache = array_slice(self::$cache, -$maxCacheEntries, null, true);
            Logger::info("Process cache trimmed to $maxCacheEntries entries");
        }

        self::$lastCleanup = $now;
    }

    private static function isLockStale(int $lockTimeout): bool
    {
        if (!self::$lockFp) {
            return false;
        }

        $lockFile = sys_get_temp_dir() . '/tcp_monitor_process_cache.lock';
        if (!file_exists($lockFile)) {
            return false;
        }

        $lockAge = time() - filemtime($lockFile);
        return $lockAge > $lockTimeout;
    }

    private static function acquireLock(int $lockTimeout): bool
    {
        self::$building = true;
        self::$lockAcquired = time();
        return true;
    }

    private static function releaseLock(): void
    {
        if (self::$lockFp) {
            flock(self::$lockFp, LOCK_UN);
            fclose(self::$lockFp);
            self::$lockFp = null;
        }
        self::$building = false;
        self::$lockAcquired = 0;
    }

    private static function buildProcessMap(): array
    {
        if (!Config::get('enable_process_scan', true)) {
            return [];
        }

        Security::validateProcFilesystem();

        $processMap = [];
        $inodesList = self::extractInodesFromProcNet();
        self::$connectionInodes = $inodesList;
        self::$connectionInodeSet = array_fill_keys($inodesList, true);

        if (empty($inodesList)) {
            Logger::info("No inodes found in /proc/net files");
            return $processMap;
        }

        self::$scanStartTime = time();
        $maxScanTime = Config::get('max_process_scan_time', 30);

        $procDir = opendir('/proc');
        if ($procDir === false) {
            throw new RuntimeException("Cannot open /proc directory");
        }

        try {
            while (($entry = readdir($procDir)) !== false) {
                if (!ctype_digit($entry)) {
                    continue;
                }

                if ((time() - self::$scanStartTime) > $maxScanTime) {
                    Logger::warning("Process scan timeout after " . $maxScanTime . " seconds");
                    break;
                }

                $pid = (int)$entry;
                $processDir = "/proc/{$pid}";

                if (!is_dir($processDir)) {

                    continue;

                }

                $foundInodes = self::scanProcessInodes($pid);
                if (!empty($foundInodes)) {
                    $processName = self::getProcessName($pid);
                    if ($processName === "PID: $pid" && !is_dir("/proc/$pid")) {
                        continue;
                    }
                    foreach ($foundInodes as $inode) {
                        $processMap[$inode] = $processName;
                    }

                    if (count($processMap) >= count($inodesList)) {
                        Logger::debug("Found all inodes, stopping scan early");
                        break;
                    }
                }

                PerformanceTracker::recordOperation('process_scan');
            }
        } finally {
            closedir($procDir);
        }

        $duration = time() - self::$scanStartTime;
        Logger::info(sprintf("Built process map with %d entries in %ds", count($processMap), $duration));
        return $processMap;
    }

    private static function extractInodesFromProcNet(): array
    {
        $inodes = [];
        $maxInodes = Config::get('max_inodes_to_scan', 100000);
        $files = ['/proc/net/tcp', '/proc/net/tcp6', '/proc/net/udp', '/proc/net/udp6'];

        foreach ($files as $file) {
            if (count($inodes) >= $maxInodes) {
                Logger::warning("Reached maximum inode scan limit of $maxInodes");
                break;
            }

            if (!Security::validatePath($file)) {
                continue;
            }

            if (!file_exists($file)) {

                continue;

            }

            PerformanceTracker::startTimer("read_$file");

            $handle = null;
            try {
                $handle = fopen($file, 'r');
                if ($handle === false) {
                    continue;
                }

                $lineCount = 0;
                $maxConnections = Config::get('max_connections_per_scan', 50000);

                while (($line = fgets($handle)) !== false) {
                    $lineCount++;
                    if ($lineCount > $maxConnections) {
                        Logger::warning("Reached max connections limit for $file at line $lineCount");
                        break;
                    }

                    $fields = preg_split('/\s+/', trim($line));
                    if (isset($fields[9]) && ctype_digit($fields[9])) {
                        if ($fields[9] !== '0') {
                            $inodes[] = (int)$fields[9];
                        }
                        if (count($inodes) >= $maxInodes) {
                            break;
                        }
                    }
                    PerformanceTracker::recordOperation('inode_extraction');
                }
            } catch (Throwable $e) {
                Logger::error("Error reading $file: " . $e->getMessage());
            } finally {
                if ($handle && is_resource($handle)) {
                    fclose($handle);
                }
                PerformanceTracker::stopTimer("read_$file");
            }
        }

        $inodes = array_unique($inodes);
        sort($inodes);
        return $inodes;
    }

    private static function scanProcessInodes(int $pid): array
    {
        if (self::$connectionInodeSet === null || self::$connectionInodeSet === []) {
            return [];
        }

        $foundInodes = [];
        $fdPath = "/proc/{$pid}/fd";

        if (!is_dir($fdPath)) {
            return $foundInodes;
        }

        $fds = @scandir($fdPath);
        if ($fds === false) {
            return $foundInodes;
        }

        foreach ($fds as $fd) {
            if ($fd === '.' || $fd === '..') {
                continue;
            }

            $link = @readlink($fdPath . '/' . $fd);
            if ($link !== false && preg_match('/socket:\[(\d+)\]/', $link, $matches)) {
                $inode = (int)$matches[1];
                if (isset(self::$connectionInodeSet[$inode])) {
                    $foundInodes[] = $inode;
                }
            }

            PerformanceTracker::recordOperation('fd_scan');
        }

        return $foundInodes;
    }

    private static function getProcessName(int $pid): string
    {
        $commPath = "/proc/{$pid}/comm";
        if (!is_readable($commPath)) {
            return "PID: $pid";
        }

        $processName = @file_get_contents($commPath, false, null, 4096);
        if ($processName === false) {
            return "PID: $pid";
        }

        return Security::sanitizeOutput(trim($processName)) . " (PID: $pid)";
    }

    private static function enforceCacheLimits(): void
    {
        $maxSize = Config::get('max_cache_size', 10000);
        if (count(self::$cache) > $maxSize) {
            self::$cache = array_slice(self::$cache, -$maxSize, null, true);
            Logger::info("Process cache trimmed to $maxSize entries");
        }
    }

    public static function clearCache(): void
    {
        self::$cache = [];
        self::$lastBuild = 0;
        self::$hits = 0;
        self::$misses = 0;
        self::$lastScan = 0;
        self::$building = false;
        self::$lockAcquired = 0;
        self::$connectionInodes = null;
        self::$connectionInodeSet = null;
        if (self::$lockFp) {
            fclose(self::$lockFp);
            self::$lockFp = null;
        }
    }

    public static function disableProcessScan(): void
    {
        Config::set('enable_process_scan', false);
    }

    public static function getStats(): array
    {
        $total = self::$hits + self::$misses;
        return [
            'cache_size' => count(self::$cache),
            'hits' => self::$hits,
            'misses' => self::$misses,
            'hit_rate' => $total > 0 ? round(self::$hits / $total * 100, 2) : 0,
            'building' => self::$building,
            'lock_age' => self::$lockAcquired > 0 ? time() - self::$lockAcquired : 0
        ];
    }
}

final class IPUtils
{
    public static function hexToIpv4(string $hex): string
    {
        if (strlen($hex) !== IPV4_HEX_LENGTH || !ctype_xdigit($hex)) {
            return '0.0.0.0';
        }

        $parts = [];
        for ($i = 0; $i < IPV4_HEX_LENGTH; $i += 2) {
            $parts[] = hexdec(substr($hex, $i, 2));
        }

        return implode('.', array_reverse($parts));
    }

    public static function hexToIpv6(string $hex): string
    {
        if (strlen($hex) !== IPV6_HEX_LENGTH || !ctype_xdigit($hex)) {
            return '::';
        }

        $networkHex = '';
        foreach (str_split($hex, 8) as $word) {
            $networkHex .= implode('', array_reverse(str_split($word, 2)));
        }

        $packed = pack('H*', $networkHex);
        if ($packed === false || strlen($packed) !== 16) {
            return '::';
        }

        $address = inet_ntop($packed);
        return $address !== false ? $address : '::';
    }

    public static function ipInCidr(string $ip, string $cidr): bool
    {
        $parts = explode('/', $cidr, 2);
        if (count($parts) !== 2) {
            return false;
        }

        list($subnet, $mask) = $parts;
        if (!ctype_digit((string)$mask)) {
            return false;
        }

        $mask = (int)$mask;

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return self::ipv4InCidr($ip, $subnet, $mask);
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return self::ipv6InCidr($ip, $subnet, $mask);
        }

        return false;
    }

    private static function ipv4InCidr(string $ip, string $subnet, int $mask): bool
    {
        if ($mask < 0 || $mask > 32) {
            return false;
        }

        $ipLong = ip2long($ip);
        $subnetLong = ip2long($subnet);
        if ($ipLong === false || $subnetLong === false) {
            return false;
        }

        if ($mask === 0) {
            return true;
        }
        if ($mask === 32) {
            return $ipLong === $subnetLong;
        }

        $maskLong = (0xFFFFFFFF << (32 - $mask)) & 0xFFFFFFFF;
        return ($ipLong & $maskLong) === ($subnetLong & $maskLong);
    }

    private static function ipv6InCidr(string $ip, string $subnet, int $mask): bool
    {
        if ($mask < 0 || $mask > 128) {
            return false;
        }

        $ipBin = inet_pton($ip);
        $subnetBin = inet_pton($subnet);

        if ($ipBin === false || $subnetBin === false || strlen($ipBin) !== 16 || strlen($subnetBin) !== 16) {
            return false;
        }
        if ($mask === 0) {
            return true;
        }
        if ($mask === 128) {
            return hash_equals($ipBin, $subnetBin);
        }

        $binMask = str_repeat('f', intdiv($mask, 4));
        if ($mask % 4) {
            $binMask .= dechex((15 << (4 - ($mask % 4))) & 15);
        }
        $binMask = str_pad($binMask, 32, '0');
        $binMask = pack('H*', $binMask);
        if ($binMask === false || strlen($binMask) !== 16) {
            return false;
        }

        for ($i = 0; $i < 16; $i++) {
            if ((ord($ipBin[$i]) & ord($binMask[$i])) !== (ord($subnetBin[$i]) & ord($binMask[$i]))) {
                return false;
            }
        }
        return true;
    }
}

final class ConnectionCache
{
    private static array $cache = [];
    private static int $hits = 0;
    private static int $misses = 0;
    private static array $processCache = [];
    private static int $processCacheSize = 0;
    private static int $lastProcessCacheCleanup = 0;

    public static function getConnections(string $file, int $family, bool $includeProcess = false): array
    {
        $maxConnections = Config::get('max_connections_per_scan', 50000);

        $key = $file . '_' . $family . '_' . (int)$includeProcess;

        $fileHash = self::getFileHash($file);
        if ($fileHash === null) {
            return [];
        }

        $cacheKey = $key . '_' . $fileHash;

        if (!isset(self::$cache[$cacheKey]) || self::isCacheExpired($cacheKey)) {
            self::$misses++;
            PerformanceTracker::startTimer("read_connections_$family");
            $connections = self::readConnections($file, $family, $includeProcess);

            if (count($connections) > $maxConnections) {
                $connections = array_slice($connections, 0, $maxConnections);
                Logger::warning("Limited connections to $maxConnections for $file");
            }

            self::$cache[$cacheKey] = [
                'data' => $connections,
                'timestamp' => time(),
                'size' => count($connections)
            ];
            PerformanceTracker::stopTimer("read_connections_$family");
            self::cleanupOldCache();
        } else {
            self::$hits++;
        }

        return self::$cache[$cacheKey]['data'];
    }

    private static function isCacheExpired(string $cacheKey): bool
    {
        return (time() - self::$cache[$cacheKey]['timestamp']) >= Config::get('connection_cache_ttl', 1);
    }

    private static function getFileHash(string $file): ?string
    {
        if (!Security::validatePath($file)) {
            Logger::debug("Invalid path for file hash: $file");
            return null;
        }

        if (!is_file($file) || !is_readable($file)) {
            Logger::debug("Cannot access file for hash: $file");
            return null;
        }

        return $file;
    }

    private static function readConnections(string $file, int $family, bool $includeProcess): array
    {
        if (!Security::validatePath($file)) {
            throw new RuntimeException("Security violation: Invalid file path '$file'");
        }

        if (!is_file($file) || !is_readable($file)) {
            return [];
        }

        $handle = @fopen($file, 'r');
        if ($handle === false) {
            Logger::warning("Cannot open $file");
            return [];
        }
        fgets($handle);

        $processMap = $includeProcess ? ProcessCache::getProcessMap() : null;

        $connections = [];
        $lineCount = 0;
        $maxConnections = Config::get('max_connections_per_scan', 50000);

        try {
            while (($line = fgets($handle, 8192)) !== false) {
                $lineCount++;
                if ($lineCount > $maxConnections) {
                    Logger::warning("Reached max connections limit for $file at line $lineCount");
                    break;
                }

                PerformanceTracker::recordOperation('connection_parse');
                $line = trim($line);
                if ($line === '') {
                    continue;
                }

                $fields = preg_split('/\s+/', $line);
                if (count($fields) < 10) {
                    continue;
                }

                $connection = self::parseConnectionLine($fields, $family, $processMap);
                if ($connection !== null) {
                    $connections[] = $connection;
                }
            }
        } catch (Throwable $e) {
            Logger::error("Error reading connections from $file: " . $e->getMessage());
            throw $e;
        } finally {
            fclose($handle);
        }

        return $connections;
    }

    private static function parseConnectionLine(array $fields, int $family, ?array $processMap): ?array
    {
        if (!isset($fields[1], $fields[2], $fields[3], $fields[9])) {
            return null;
        }

        $localParts = explode(':', $fields[1], 2);
        $remoteParts = explode(':', $fields[2], 2);

        if (count($localParts) !== 2 || count($remoteParts) !== 2) {
            return null;
        }

        list($localIpHex, $localPortHex) = $localParts;
        list($remoteIpHex, $remotePortHex) = $remoteParts;

        if ($family === AF_INET) {
            $localIp = IPUtils::hexToIpv4($localIpHex);
            $remoteIp = IPUtils::hexToIpv4($remoteIpHex);
        } else {
            $localIp = IPUtils::hexToIpv6($localIpHex);
            $remoteIp = IPUtils::hexToIpv6($remoteIpHex);
        }

        $localPort = hexdec($localPortHex);
        $remotePort = hexdec($remotePortHex);
        $stateCode = strtoupper($fields[3]);
        $state = TCP_STATES[$stateCode] ?? "UNKNOWN(0x$stateCode)";
        $proto = ($family === AF_INET) ? 'IPv4' : 'IPv6';
        $inode = $fields[9];
        $process = $processMap ? self::getProcessByInode($inode, $processMap) : '';
        $process = Security::sanitizeOutput($process);

        return [
            'proto'       => $proto,
            'uid'         => (int)$fields[7],
            'tx_queue'    => hexdec(explode(':', $fields[4])[0]),
            'rx_queue'    => hexdec(explode(':', $fields[4])[1] ?? '0'),
            'state'       => $state,
            'local_ip'    => $localIp,
            'local_port'  => $localPort,
            'remote_ip'   => $remoteIp,
            'remote_port' => $remotePort,
            'inode'       => $inode,
            'process'     => $process,
            'timestamp'   => time()
        ];
    }

    private static function getProcessByInode(string $inode, array $processMap): string
    {
        return $processMap[$inode] ?? '[unknown]';
    }

    private static function cleanupOldCache(): void
    {
        $now = time();
        $ttl = Config::get('connection_cache_ttl', 1);
        $maxSize = Config::get('max_cache_size', 10000);

        foreach (self::$cache as $key => $data) {
            if ($now - $data['timestamp'] > $ttl * 2) {
                unset(self::$cache[$key]);
            }
        }

        if (count(self::$cache) > $maxSize) {
            uasort(self::$cache, fn($a, $b) => $b['timestamp'] <=> $a['timestamp']);
            self::$cache = array_slice(self::$cache, 0, $maxSize, true);
        }
    }

    public static function clearCache(): void
    {
        self::$cache = [];
        self::$hits = 0;
        self::$misses = 0;
        self::$processCache = [];
        self::$processCacheSize = 0;
    }

    public static function getStats(): array
    {
        $total = self::$hits + self::$misses;
        return [
            'cache_entries' => count(self::$cache),
            'hits' => self::$hits,
            'misses' => self::$misses,
            'hit_rate' => $total > 0 ? round(self::$hits / $total * 100, 2) : 0,
            'process_cache_entries' => self::$processCacheSize
        ];
    }
}

final class OutputFormatter
{
    public static function formatTable(array $connections, bool $showProcess = false): string
    {
        if (empty($connections)) {
            return "No connections found.\n";
        }

        self::sortConnections($connections);
        $outputLines = [];
        $outputLines[] = "\nNETWORK SOCKETS:\n";

        if ($showProcess) {
            $outputLines[] = sprintf("%-9s %-15s %-25s %-25s %-30s\n",
                "Family", "State", "Local Address", "Remote Address", "Process");
            $outputLines[] = str_repeat("-", 105) . "\n";

            foreach ($connections as $c) {
                $color = self::getStateColor($c['state']);
                $reset = Config::get('colors_enabled') ? COLORS['reset'] : '';
                $process = $c['process'] ?: '[unknown]';
                $outputLines[] = sprintf(
                    "%-9s {$color}%-15s{$reset} %-25s %-25s %-30s\n",
                    ($c['transport'] ?? 'TCP') . '/' . $c['proto'],
                    $c['state'],
                    self::endpoint($c['local_ip'], $c['local_port']),
                    self::endpoint($c['remote_ip'], $c['remote_port']),
                    substr($process, 0, 30)
                );
            }
        } else {
            $outputLines[] = sprintf("%-9s %-15s %-25s %-25s\n",
                "Family", "State", "Local Address", "Remote Address");
            $outputLines[] = str_repeat("-", 75) . "\n";

            foreach ($connections as $c) {
                $color = self::getStateColor($c['state']);
                $reset = Config::get('colors_enabled') ? COLORS['reset'] : '';
                $outputLines[] = sprintf(
                    "%-9s {$color}%-15s{$reset} %-25s %-25s\n",
                    ($c['transport'] ?? 'TCP') . '/' . $c['proto'],
                    $c['state'],
                    self::endpoint($c['local_ip'], $c['local_port']),
                    self::endpoint($c['remote_ip'], $c['remote_port'])
                );
            }
        }

        $stats = self::getConnectionStats($connections);
        $outputLines[] = self::formatSummary($stats);
        return implode('', $outputLines);
    }

    public static function formatJson(array $connections, bool $includeStats = false): string
    {
        if ($includeStats) {
            $output = [
                'connections' => $connections,
                'statistics' => self::getConnectionStats($connections),
                'metadata' => [
                    'generated_at' => date('c'),
                    'count' => count($connections)
                ]
            ];
        } else {
            $output = $connections;
        }

        return json_encode($output, JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR) . "\n";
    }

    public static function formatCsv(array $connections): string
    {

        $outputLines = ["Protocol,State,Local IP,Local Port,Remote IP,Remote Port,Process,Inode\n"];

        foreach ($connections as $conn) {
            $outputLines[] = sprintf(
                "%s,%s,%s,%d,%s,%d,%s,%s\n",
                $conn['proto'],
                $conn['state'],
                $conn['local_ip'],
                $conn['local_port'],
                $conn['remote_ip'],
                $conn['remote_port'],
                self::escapeCsvField($conn['process']),
                $conn['inode']
            );
        }

        return implode('', $outputLines);
    }

    public static function formatStatistics(array $connections): string
    {
        $stats = self::getConnectionStats($connections);
        $outputLines = [];
        $outputLines[] = "\nNETWORK SOCKET STATISTICS\n";
        $outputLines[] = str_repeat("=", 50) . "\n";
        $outputLines[] = "Generated at: " . $stats['timestamp'] . "\n";
        $outputLines[] = "Total connections: " . $stats['total'] . "\n";
        $outputLines[] = "IPv4 connections: " . $stats['ipv4'] . "\n";
        $outputLines[] = "IPv6 connections: " . $stats['ipv6'] . "\n\n";

        $outputLines[] = "Connections by State:\n";
        $outputLines[] = str_repeat("-", 30) . "\n";
        foreach ($stats['by_state'] as $state => $count) {
            $color = self::getStateColor($state);
            $reset = Config::get('colors_enabled') ? COLORS['reset'] : '';
            $outputLines[] = sprintf("{$color}%-20s{$reset}: %d\n", $state, $count);
        }

        if (!empty($stats['by_process'])) {
            $outputLines[] = "\nConnections by Process (Top 10):\n";
            $outputLines[] = str_repeat("-", 50) . "\n";

            uasort($stats['by_process'], fn($a, $b) => $b <=> $a);

            $count = 0;
            foreach ($stats['by_process'] as $process => $connCount) {
                if (empty($process) || $process === '[unknown]') {
                    continue;
                }
                $outputLines[] = sprintf("%-40s: %d\n", $process, $connCount);
                if (++$count >= 10) {
                    break;
                }
            }
        }

        return implode('', $outputLines);
    }

    public static function getConnectionStats(array $connections): array
    {
        $stats = [
            'total' => count($connections),
            'ipv4' => 0,
            'ipv6' => 0,
            'by_state' => [],
            'by_process' => [],
            'timestamp' => date('c')
        ];

        foreach ($connections as $conn) {
            if ($conn['proto'] === 'IPv4') {
                $stats['ipv4']++;
            } else {
                $stats['ipv6']++;
            }

            $stats['by_state'][$conn['state']] = ($stats['by_state'][$conn['state']] ?? 0) + 1;

            if (!empty($conn['process'])) {
                $stats['by_process'][$conn['process']] = ($stats['by_process'][$conn['process']] ?? 0) + 1;
            }
        }

        if ($stats['total'] > 0) {
            $stats['ipv4_percent'] = round(($stats['ipv4'] / $stats['total']) * 100, 2);
            $stats['ipv6_percent'] = round(($stats['ipv6'] / $stats['total']) * 100, 2);
        }

        return $stats;
    }

    private static function endpoint(string $address, int $port): string
    {
        if (str_contains($address, ':')) {
            return "[$address]:$port";
        }

        return "$address:$port";
    }

    private static function sortConnections(array &$connections): void
    {
        usort($connections, function ($a, $b) {
            return $a['local_port'] <=> $b['local_port'] ?:
                   $a['proto'] <=> $b['proto'] ?:
                   $a['state'] <=> $b['state'];
        });
    }

    private static function getStateColor(string $state): string
    {
        return Config::get('colors_enabled') ? (COLORS[$state] ?? "\033[38;2;185;201;237m") : "";
    }

    private static function formatSummary(array $stats): string
    {
        $output = "\nSummary: " . $stats['total'] . " total connections ({$stats['ipv4']} IPv4, {$stats['ipv6']} IPv6)\n";

        if (!empty($stats['by_state'])) {
            $output .= "By state: ";
            $stateStrings = [];
            foreach ($stats['by_state'] as $state => $count) {
                $color = self::getStateColor($state);
                $reset = Config::get('colors_enabled') ? COLORS['reset'] : '';
                $stateStrings[] = "{$color}{$state}{$reset}: $count";
            }
            $output .= implode(", ", $stateStrings) . "\n";
        }

        return $output;
    }

    private static function escapeCsvField(string $field): string
    {
        if (preg_match('/^[\s]*[=+@-]/', $field) === 1) {
            $field = "'" . $field;
        }
        $field = str_replace('"', '""', $field);
        if (str_contains($field, ',') || str_contains($field, '"') ||
            str_contains($field, "\n") || str_contains($field, "\r")) {
            return '"' . $field . '"';
        }
        return $field;
    }

    public static function stripColors(string $text): string
    {
        return preg_replace('/\033\[[0-9;]*m/', '', $text);
    }
}

final class ConnectionFilter
{
    public static function filter(array $connections, array $options): array
    {
        $filtered = $connections;

        $states = self::getRequestedStates($options);
        if ($states) {
            $filtered = array_filter($filtered, fn($c) => in_array($c['state'], $states, true));
        }

        if (isset($options['port'])) {
            $port = InputValidator::validatePort($options['port']);
            $filtered = array_filter($filtered, fn($c) =>
                $c['local_port'] === $port || $c['remote_port'] === $port);
        }

        if (isset($options['local-ip'])) {
            $localIp = InputValidator::validateIpFilter($options['local-ip']);
            $filtered = array_filter($filtered, fn($c) =>
                self::ipMatchesFilter($c['local_ip'], $localIp));
        }

        if (isset($options['remote-ip'])) {
            $remoteIp = InputValidator::validateIpFilter($options['remote-ip']);
            $filtered = array_filter($filtered, fn($c) =>
                self::ipMatchesFilter($c['remote_ip'], $remoteIp));
        }

        $ipv4Only = isset($options['ipv4']) && !isset($options['ipv6']);
        $ipv6Only = isset($options['ipv6']) && !isset($options['ipv4']);

        if ($ipv4Only) {
            $filtered = array_filter($filtered, fn($c) => $c['proto'] === 'IPv4');
        } elseif ($ipv6Only) {
            $filtered = array_filter($filtered, fn($c) => $c['proto'] === 'IPv6');
        }

        return array_values($filtered);
    }

    private static function getRequestedStates(array $options): array
    {
        $states = [];
        if (isset($options['listen'])) {
            $states[] = 'LISTEN';
            $states[] = 'UNCONNECTED';
        }
        if (isset($options['established'])) {
            $states[] = 'ESTABLISHED';
        }
        if (isset($options['timewait'])) {
            $states[] = 'TIME_WAIT';
        }
        if (isset($options['closewait'])) {
            $states[] = 'CLOSE_WAIT';
        }
        if (isset($options['finwait'])) {
            $states[] = 'FIN_WAIT1';
            $states[] = 'FIN_WAIT2';
        }
        return $states;
    }

    private static function ipMatchesFilter(string $ip, string $filter): bool
    {
        if (inet_pton($ip) === inet_pton($filter) && !str_contains($filter, '/')) {
            return true;
        }
        if (str_contains($filter, '/')) {
            return IPUtils::ipInCidr($ip, $filter);
        }
        return false;
    }
}

final class ConnectionHistory
{
    private static array $history = [];
    private static array $lastKeys = [];

    public static function trackChanges(array $current): array
    {
        $changes = [
            'timestamp' => time(),
            'total' => count($current),
            'added' => [],
            'removed' => []
        ];

        $currentKeys = array_map([self::class, 'getConnectionKey'], $current);

        if (!empty(self::$history)) {
            $changes['added'] = array_values(array_diff($currentKeys, self::$lastKeys));
            $changes['removed'] = array_values(array_diff(self::$lastKeys, $currentKeys));
        }

        self::$lastKeys = $currentKeys;

        self::$history[] = [
            'connection_count' => count($current),
            'changes' => ['timestamp' => $changes['timestamp'], 'added' => count($changes['added']), 'removed' => count($changes['removed'])]
        ];

        $maxHistory = Config::get('max_history', 1000);
        if (count(self::$history) > $maxHistory) {
            array_shift(self::$history);
        }

        return $changes;
    }

    private static function getConnectionKey(array $conn): string
    {
        return sprintf("%s:%d-%s:%d-%s",
            $conn['local_ip'],
            $conn['local_port'],
            $conn['remote_ip'],
            $conn['remote_port'],
            $conn['state']
        );
    }

    public static function cleanupOldHistory(int $maxAge = 3600): void
    {
        $now = time();
        self::$history = array_filter(self::$history, function($entry) use ($now, $maxAge) {
            return ($now - $entry['changes']['timestamp']) <= $maxAge;
        });
    }

    public static function clearHistory(): void
    {
        self::$history = [];
        self::$lastKeys = [];
    }

    public static function getHistoryStats(): array
    {
        $totalTracked = 0;
        foreach (self::$history as $entry) {
            $totalTracked += $entry['connection_count'];
        }

        return [
            'history_size' => count(self::$history),
            'total_tracked' => $totalTracked
        ];
    }
}

final class SignalHandler
{
    private static ?int $pendingSignal = null;
    private static int $startTime;
    private static bool $initialized = false;
    private static bool $shouldExit = false;

    public static function init(): void
    {
        if (self::$initialized) {
            return;
        }

        if (!extension_loaded('pcntl')) {
            Logger::warning("PCNTL extension not loaded - signal handling disabled");
            return;
        }

        self::$startTime = time();
        self::$initialized = true;

        pcntl_signal(SIGINT, [self::class, 'handleSignal']);
        pcntl_signal(SIGTERM, [self::class, 'handleSignal']);
        pcntl_signal(SIGHUP, [self::class, 'handleSignal']);
        pcntl_signal(SIGUSR1, [self::class, 'handleSignal']);

        if (function_exists('pcntl_async_signals')) {
            pcntl_async_signals(true);
        }
    }

    public static function handleSignal(int $signo): void
    {
        if ($signo === SIGINT || $signo === SIGTERM) {
            self::$shouldExit = true;
        }
        self::$pendingSignal = $signo;
    }

    public static function processPendingSignals(): void
    {
        if (self::$pendingSignal === null) {
            return;
        }

        $signo = self::$pendingSignal;
        self::$pendingSignal = null;

        switch ($signo) {
            case SIGINT:
            case SIGTERM:
                $duration = time() - self::$startTime;
                fwrite(STDERR, "Monitoring stopped after {$duration} seconds.\n");
                Logger::info("Received signal $signo, shutting down after $duration seconds");
                ProcessCache::clearCache();
                ConnectionCache::clearCache();
                ConnectionHistory::clearHistory();
                Logger::shutdown();
                exit(0);
            case SIGHUP:
                Logger::info("Received SIGHUP, reloading configuration");
                Config::reload();
                break;
            case SIGUSR1:
                $metrics = PerformanceTracker::getMetrics();
                Logger::debug("Debug signal received - Metrics: " . json_encode($metrics));
                break;
        }
    }

    public static function shouldExit(): bool
    {
        if (extension_loaded('pcntl')) {
            pcntl_signal_dispatch();
        }
        self::processPendingSignals();
        return self::$shouldExit;
    }

    public static function reset(): void
    {
        self::$pendingSignal = null;
        self::$initialized = false;
        self::$shouldExit = false;
    }
}

final class TCPConnectionMonitor
{
    private array $options;

    public function __construct(array $options = [])
    {
        $this->options = $options;
    }

    public function getConnections(): array
    {
        if (!RateLimiter::checkLimit()) {
            $current = RateLimiter::getCurrentCount();
            $max = Config::get('rate_limit_requests', 100);
            throw new RuntimeException("Rate limit exceeded ($current/$max requests per minute)");
        }

        $includeProcess = isset($this->options['processes']);

        $connections = [];
        $protocols = isset($this->options['udp']) ? ['udp'] : ['tcp'];
        if (isset($this->options['tcp']) && !in_array('tcp', $protocols, true)) {
            $protocols[] = 'tcp';
        }
        foreach ($protocols as $protocol) {
            foreach ([AF_INET => '', AF_INET6 => '6'] as $family => $suffix) {
                $rows = ConnectionCache::getConnections('/proc/net/' . $protocol . $suffix, $family, $includeProcess);
                foreach ($rows as $row) {
                    $row['transport'] = strtoupper($protocol);
                    if ($protocol === 'udp') {
                        $row['state'] = $row['remote_port'] === 0 ? 'UNCONNECTED' : 'CONNECTED';
                    }
                    $connections[] = $row;
                }
            }
        }

        return ConnectionFilter::filter($connections, $this->options);
    }

    public function getStatistics(): array
    {
        $connections = $this->getConnections();
        return [
            'connections' => $connections,
            'stats' => OutputFormatter::getConnectionStats($connections)
        ];
    }
}

final class ConnectionWatcher
{
    private TCPConnectionMonitor $monitor;

    public function __construct(TCPConnectionMonitor $monitor)
    {
        $this->monitor = $monitor;
    }

    public function watch(array $options, int $interval = 2): void
    {
        $iteration = 0;

        SignalHandler::init();

        fwrite(STDERR, "Watching TCP connections (refresh every {$interval}s). Press Ctrl+C to stop.\n");
        fwrite(STDERR, "Started at: " . date('Y-m-d H:i:s') . "\n\n");

        while (!SignalHandler::shouldExit()) {
            $iteration++;
            $structured = isset($options['json']) || isset($options['j']) || isset($options['ndjson']) || isset($options['csv']);
            if (!$structured && Config::get('colors_enabled')) {
                echo "\033[2J\033[;H";
            }

            $connections = $this->monitor->getConnections();
            $totalCount = count($connections);
            $maxWatchConnections = Config::get('max_watch_connections', 100000);
            $truncated = false;

            if ($totalCount > $maxWatchConnections) {
                Logger::warning(sprintf(
                    "Connection count %d exceeds watch limit %d, truncating",
                    $totalCount,
                    $maxWatchConnections
                ));
                $connections = array_slice($connections, 0, $maxWatchConnections);
                $truncated = true;
            }

            $changes = ConnectionHistory::trackChanges($connections);
            if (!$structured) {
                self::displayChanges($changes, $iteration);
            }

            $displayCount = count($connections);
            if (!$structured) {
                echo "[" . date('H:i:s') . "] Iteration: $iteration | Connections: $displayCount";
                if ($truncated) {
                    echo " | Total detected: $totalCount";
                }
                echo "\n" . str_repeat("-", 60) . "\n";
            }
            $output = self::formatOutput($connections, $options);
            if (isset($options['output'])) {
                Exporter::toFileWithBackup(OutputFormatter::stripColors($output), $options['output']);
                fwrite(STDERR, "Output written to: " . Security::sanitizeOutput($options['output']) . "\n");
            } else {
                echo $output;
            }

            $slept = 0;
            while ($slept < $interval && !SignalHandler::shouldExit()) {
                sleep(1);
                $slept++;
            }

            if (SignalHandler::shouldExit()) {
                break;
            }
        }
    }

    private static function formatOutput(array $connections, array $options): string
    {
        if (isset($options['count'])) {
            $stats = OutputFormatter::getConnectionStats($connections);
            return "Counts: total={$stats['total']} IPv4={$stats['ipv4']} IPv6={$stats['ipv6']}\n";
        }

        if (isset($options['ndjson'])) {
            return json_encode($connections, JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR) . "\n";
        }
        if (isset($options['j']) || isset($options['json'])) {
            return OutputFormatter::formatJson($connections, isset($options['stats']));
        }

        if (isset($options['csv'])) {
            return OutputFormatter::formatCsv($connections);
        }

        if (isset($options['stats'])) {
            return OutputFormatter::formatStatistics($connections);
        }

        return OutputFormatter::formatTable($connections, isset($options['processes']));
    }

    private static function displayChanges(array $changes, int $iteration): void
    {
        if ($iteration === 1) {
            return;
        }

        $totalChanges = count($changes['added']) + count($changes['removed']);
        if ($totalChanges === 0) {
            echo "No changes since last refresh\n";
            return;
        }

        echo "Changes: \033[32m+" . count($changes['added']) . "\033[0m \033[31m-" . count($changes['removed']) . "\033[0m\n";

        if (!empty($changes['added'])) {
            echo "\033[32mNew connections:\033[0m\n";
            foreach (array_slice($changes['added'], 0, 3) as $key) {
                echo "  + $key\n";
            }
            if (count($changes['added']) > 3) {
                echo "  ... and " . (count($changes['added']) - 3) . " more\n";
            }
        }

        if (!empty($changes['removed'])) {
            echo "\033[31mClosed connections:\033[0m\n";
            foreach (array_slice($changes['removed'], 0, 3) as $key) {
                echo "  - $key\n";
            }
            if (count($changes['removed']) > 3) {
                echo "  ... and " . (count($changes['removed']) - 3) . " more\n";
            }
        }

        echo "\n";
    }
}

final class OptionParser
{
    public static function parse(array $argv): array
    {
        $script = basename($argv[0] ?? 'tcp_monitor.php');

        $options = getopt("jlpv", [
            "json", "help", "listen", "established", "count", "processes",
            "timewait", "closewait", "finwait", "port:", "watch::",
            "local-ip:", "remote-ip:", "stats", "ipv4", "ipv6", "verbose",
            "csv", "output:", "log-file:", "no-processes", "debug",
            "config:", "env-file:", "version", "routes", "interfaces", "udp", "tcp", "ndjson", "no-color", "self-test", "audit", "lookup:", "traffic", "sample:"
        ], $restIndex);

        foreach ($options as $name => $value) {
            if (is_array($value)) {
                throw new InvalidArgumentException("Repeated option: $name");
            }
        }

        if (isset($options['help'])) {
            self::displayHelp($script);
            exit(0);
        }

        if (isset($options['version'])) {
            echo "PHP Routes 3.3.0\n";
            exit(0);
        }

        if ($restIndex < count($argv)) {
            throw new InvalidArgumentException("Unexpected argument: " . $argv[$restIndex]);
        }
        foreach (array_slice($argv, 1) as $argument) {
            if (str_starts_with($argument, '--')) {
                $name = explode('=', substr($argument, 2), 2)[0];
                if (!array_key_exists($name, $options)) {
                    throw new InvalidArgumentException("Unknown or incomplete option: $argument");
                }
            }
        }
        self::loadConfig($options);
        if (isset($options['no-color']) || !function_exists('stream_isatty') || !stream_isatty(STDOUT)) {
            Config::set('colors_enabled', false);
        }
        if (isset($options['l'])) {
            $options['listen'] = false;
        }
        if (isset($options['p'])) {
            $options['processes'] = false;
        }
        self::validateOptions($options);
        return $options;
    }

    private static function loadConfig(array &$options): void
    {
        if (isset($options['env-file'])) {
            Config::loadFromEnvFile($options['env-file']);
        }

        if (isset($options['config'])) {
            Config::loadFromFile($options['config']);
        }

        Config::loadFromEnv();
        Config::validate();
        Logger::setLogLevel(Config::get('log_level', 'INFO'));
    }

    private static function validateOptions(array &$options): void
    {
        if (isset($options['port'])) {
            $options['port'] = InputValidator::validatePort($options['port']);
        }

        if (isset($options['watch'])) {
            $options['watch_interval'] = $options['watch'] === false
                ? Config::get('refresh_interval', 2)
                : InputValidator::validateInterval($options['watch']);
        }

        if (isset($options['local-ip'])) {
            $options['local-ip'] = InputValidator::validateIpFilter($options['local-ip']);
        }

        if (isset($options['remote-ip'])) {
            $options['remote-ip'] = InputValidator::validateIpFilter($options['remote-ip']);
        }

        if (isset($options['output'])) {
            $options['output'] = InputValidator::validateOutputFile($options['output']);
        }

        if (isset($options['log-file'])) {
            Logger::setLogFile($options['log-file']);
        }

        if (isset($options['debug'])) {
            Logger::setLogLevel('DEBUG');
        }

        if (isset($options['verbose']) || isset($options['v'])) {
            Logger::setLogLevel('INFO');
        }

        if (isset($options['processes']) && isset($options['no-processes'])) {
            throw new InvalidArgumentException("--processes and --no-processes cannot be used together");
        }

        if (isset($options['no-processes'])) {
            ProcessCache::disableProcessScan();
        }
    }

    private static function displayHelp(string $script): void
    {
        echo <<<HELP
Usage: php {$script} [options]

Monitor TCP connections on Linux systems.

Options:
  --audit             Inspect socket exposure and queue pressure
  --lookup <ip>       Find matching routes (procfs approximation)
  --routes            Inspect kernel routing tables
  --interfaces        Inspect interface counters
  --udp               Inspect UDP instead of TCP
  --tcp               Include TCP when UDP is selected
  --ndjson            Output compact JSON snapshots
  --no-color          Disable ANSI colors
  --self-test         Run regression tests
  --json              Output connections in JSON format
  --csv               Output connections in CSV format
  --listen            Show only listening sockets
  --established       Show only established connections
  --timewait          Show only TIME_WAIT connections
  --closewait         Show only CLOSE_WAIT connections
  --finwait           Show only FIN_WAIT1/FIN_WAIT2 connections
  --count             Only show counts (IPv4/IPv6/total)
  --processes         Show process information (slower)
  --no-processes      Disable process scanning (faster)
  --port <num>        Filter by port number
  --local-ip <ip>     Filter by local IP address (supports CIDR)
  --remote-ip <ip>    Filter by remote IP address (supports CIDR)
  --ipv4              Show only IPv4 connections
  --ipv6              Show only IPv6 connections
  --watch [sec]       Refresh continuously (default: 2s)
  --stats             Show detailed statistics
  --output <file>     Write output to file
  --log-file <file>   Write logs to file
  --config <file>     Load configuration from JSON file
  --env-file <file>   Load environment variables from file
  --verbose, -v       Show performance metrics
  --debug             Enable debug logging
  --version           Show version information
  --traffic           Measure interface throughput
  --sample <sec>      Traffic sampling interval (1-60 seconds)
  --help              Show this help message

Examples:
  php {$script} --listen --processes
  php {$script} --port 80 --established
  php {$script} --watch=5 --local-ip 192.168.1.0/24
  php {$script} --json --output connections.json

HELP;
    }
}

final class Exporter
{
    public static function toFile(string $content, string $filename): void
    {
        $tempFile = Security::createTempFile('tcpmon_', dirname($filename));

        if (file_put_contents($tempFile, $content, LOCK_EX) !== strlen($content)) {
            unlink($tempFile);
            TempFileRegistry::forget($tempFile);
            throw new RuntimeException("Failed to write to temporary file: $tempFile");
        }

        if (!rename($tempFile, $filename)) {
            unlink($tempFile);
            TempFileRegistry::forget($tempFile);
            throw new RuntimeException("Failed to rename temporary file to: $filename");
        }

        TempFileRegistry::forget($tempFile);
        Logger::info("Output written to: $filename");
    }

    public static function toFileWithBackup(string $content, string $filename): void
    {
        $backup = null;

        if (file_exists($filename)) {
            $backup = $filename . '.bak';

            if (file_exists($backup) && !unlink($backup)) {
                throw new RuntimeException("Failed to remove existing backup: $backup");
            }

            if (!rename($filename, $backup)) {
                throw new RuntimeException("Failed to create backup: $backup");
            }

            Logger::debug("Created backup: $backup");
        }

        try {
            self::toFile($content, $filename);
        } catch (Throwable $e) {
            if ($backup !== null && file_exists($backup) && !file_exists($filename)) {
                @rename($backup, $filename);
            }
            throw $e;
        }
    }
}

final class TempFileRegistry
{
    private static array $files = [];

    public static function register(string $file): void
    {
        self::$files[$file] = $file;
    }

    public static function cleanup(): void
    {
        foreach (self::$files as $file) {
            @unlink($file);
        }
        self::$files = [];
    }

    public static function forget(string $file): void
    {
        unset(self::$files[$file]);
    }

    public static function getRegisteredFiles(): array
    {
        return self::$files;
    }
}

final class Application
{
    public static function run(): void
    {
        if (PHP_SAPI !== 'cli') {
            http_response_code(403);
            exit;
        }

        try {
            if (PHP_VERSION_ID < 80000) {
                fwrite(STDERR, "PHP 8.0 or higher is required\n");
                exit(1);
            }

            PerformanceTracker::start();

            if (php_sapi_name() !== 'cli') {
                throw new RuntimeException("This script must be run from the command line.");
            }

            if (PHP_OS_FAMILY !== 'Linux') {
                throw new RuntimeException("This script is only supported on Linux systems.");
            }

            Security::validateProcFilesystem();

            if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
                fwrite(STDERR, "Note: Some information may be limited without root privileges.\n");
                Logger::info("Running without root privileges - some information may be limited");
            }

            $options = OptionParser::parse($_SERVER['argv']);
            if (isset($options['self-test'])) {
                RegressionTests::run();
                return;
            }
            if (isset($options['traffic'])) {
                InterfaceTraffic::display($options);
                return;
            }

            if (isset($options['audit']) || isset($options['lookup'])) {
                NetworkAudit::run($options);
                return;
            }
            if (isset($options['routes']) || isset($options['interfaces'])) {
                NetworkInventory::display($options);
                return;
            }

            $monitor = new TCPConnectionMonitor($options);

            if (isset($options['watch'])) {
                $watcher = new ConnectionWatcher($monitor);
                $interval = $options['watch_interval'] ?? 2;
                $watcher->watch($options, $interval);
                exit(0);
            }

            $connections = $monitor->getConnections();

            $output = '';
            if (isset($options['count'])) {
                $stats = OutputFormatter::getConnectionStats($connections);
                $output = "Counts: total={$stats['total']} IPv4={$stats['ipv4']} IPv6={$stats['ipv6']}\n";
            } elseif (isset($options['ndjson'])) {
                $output = json_encode($connections, JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR) . "\n";
            } elseif (isset($options['j']) || isset($options['json'])) {
                $output = OutputFormatter::formatJson($connections, isset($options['stats']));
            } elseif (isset($options['csv'])) {
                $output = OutputFormatter::formatCsv($connections);
            } elseif (isset($options['stats'])) {
                $output = OutputFormatter::formatStatistics($connections);
            } else {
                $output = OutputFormatter::formatTable($connections, isset($options['processes']));
            }

            if (isset($options['output'])) {
                $output = OutputFormatter::stripColors($output);
            }

            if (isset($options['output'])) {
                Exporter::toFileWithBackup($output, $options['output']);
                fwrite(STDERR, "Output written to: " . Security::sanitizeOutput($options['output']) . "\n");
            } else {
                echo $output;
            }

            self::displayPerformanceMetrics($options);

        } catch (Throwable $e) {
            ErrorHandler::handle($e, isset($options['verbose']) || isset($options['v']) || isset($options['debug']));
            exit(1);
        }
    }

    private static function displayPerformanceMetrics(array $options): void
    {
        if (isset($options['verbose']) || isset($options['v']) || isset($options['debug'])) {
            $metrics = PerformanceTracker::getMetrics();
            $processStats = ProcessCache::getStats();
            $connectionStats = ConnectionCache::getStats();
            $historyStats = ConnectionHistory::getHistoryStats();

            fwrite(STDERR, "\nPerformance Metrics:\n");
            fwrite(STDERR, str_repeat("-", 40) . "\n");
            fwrite(STDERR, "Execution time: {$metrics['execution_time']}s\n");
            fwrite(STDERR, "Memory peak: {$metrics['memory_peak_mb']} MB\n");
            fwrite(STDERR, "Operations: {$metrics['operations']}\n");

            fwrite(STDERR, "\nCache Statistics:\n");
            fwrite(STDERR, "  Process cache: {$processStats['cache_size']} entries, ");
            fwrite(STDERR, "{$processStats['hit_rate']}% hit rate\n");
            fwrite(STDERR, "  Connection cache: {$connectionStats['cache_entries']} entries, ");
            fwrite(STDERR, "{$connectionStats['hit_rate']}% hit rate\n");
            fwrite(STDERR, "  Process inode cache: {$connectionStats['process_cache_entries']} entries\n");

            fwrite(STDERR, "\nHistory Stats:\n");
            fwrite(STDERR, "  History size: {$historyStats['history_size']}\n");
            fwrite(STDERR, "  Total tracked: {$historyStats['total_tracked']}\n");

            if (!empty($metrics['timers'])) {
                fwrite(STDERR, "\nTimers:\n");
                foreach ($metrics['timers'] as $name => $timer) {
                    if (isset($timer['total'])) {
                        fwrite(STDERR, "  $name: {$timer['total']}s total, {$timer['count']} calls, {$timer['average']}s avg\n");
                    }
                }
            }

            $tempFiles = TempFileRegistry::getRegisteredFiles();
            if (!empty($tempFiles)) {
                fwrite(STDERR, "\nTemporary Files: " . count($tempFiles) . " registered\n");
            }
        }
    }
}

final class NetworkInventory
{
    private static function rows(string $path, int $skip = 0): Generator
    {
        $handle = @fopen($path, 'r');
        if ($handle === false) {
            Logger::warning("Cannot read $path");
            return;
        }

        try {
            for ($index = 0; $index < $skip; $index++) {
                fgets($handle);
            }

            $limit = Config::get('max_connections_per_scan');
            for ($index = 0; $index < $limit; $index++) {
                $line = fgets($handle, 8192);
                if ($line === false) {
                    break;
                }
                yield trim($line);
            }
        } finally {
            fclose($handle);
        }
    }

    public static function routes(array $options): array
    {
        $routes = [];
        if (!isset($options['ipv6']) || isset($options['ipv4'])) {
            foreach (self::rows('/proc/net/route', 1) as $line) {
                $fields = preg_split('/\s+/', $line);
                if (count($fields) < 11) {
                    continue;
                }
                $mask = inet_pton(IPUtils::hexToIpv4($fields[7]));
                $prefix = 0;
                foreach (str_split($mask) as $byte) {
                    $prefix += substr_count(decbin(ord($byte)), '1');
                }
                $routes[] = [
                    'family' => 'IPv4',
                    'interface' => $fields[0],
                    'destination' => IPUtils::hexToIpv4($fields[1]) . '/' . $prefix,
                    'gateway' => IPUtils::hexToIpv4($fields[2]),
                    'metric' => (int)$fields[6],
                    'flags' => $fields[3]
                ];
            }
        }
        if (!isset($options['ipv4']) || isset($options['ipv6'])) {
            foreach (self::rows('/proc/net/ipv6_route') as $line) {
                $fields = preg_split('/\s+/', $line);
                if (count($fields) < 10 || !ctype_xdigit($fields[0]) || !ctype_xdigit($fields[4]) || strlen($fields[0]) !== 32 || strlen($fields[4]) !== 32) {
                    continue;
                }
                $routes[] = [
                    'family' => 'IPv6',
                    'interface' => $fields[9],
                    'destination' => inet_ntop(hex2bin($fields[0])) . '/' . hexdec($fields[1]),
                    'gateway' => inet_ntop(hex2bin($fields[4])),
                    'metric' => hexdec($fields[5]),
                    'flags' => $fields[8]
                ];
            }
        }
        return $routes;
    }

    public static function interfaces(): array
    {
        $interfaces = [];
        foreach (self::rows('/proc/net/dev', 2) as $line) {
            $parts = explode(':', $line, 2);
            if (count($parts) !== 2) {
                continue;
            }
            $fields = preg_split('/\s+/', trim($parts[1]));
            if (count($fields) < 16) {
                continue;
            }
            $interfaces[] = [
                'interface' => trim($parts[0]),
                'rx_bytes' => (int)$fields[0],
                'rx_packets' => (int)$fields[1],
                'rx_errors' => (int)$fields[2],
                'rx_drops' => (int)$fields[3],
                'tx_bytes' => (int)$fields[8],
                'tx_packets' => (int)$fields[9],
                'tx_errors' => (int)$fields[10],
                'tx_drops' => (int)$fields[11]
            ];
        }
        return $interfaces;
    }

    public static function display(array $options): void
    {
        if (isset($options['watch']) || isset($options['csv'])) {
            throw new InvalidArgumentException('Inventory supports one-shot table or JSON output');
        }
        $inventory = ['namespace' => @readlink('/proc/self/ns/net') ?: null];
        if (isset($options['routes'])) {
            $inventory['routes'] = self::routes($options);
        }
        if (isset($options['interfaces'])) {
            $inventory['interfaces'] = self::interfaces();
        }
        if (isset($options['json']) || isset($options['j']) || isset($options['ndjson'])) {
            $output = json_encode($inventory, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE | (isset($options['ndjson']) ? 0 : JSON_PRETTY_PRINT)) . "\n";
        } else {
            $output = "NETWORK INVENTORY\nNamespace: " . $inventory['namespace'] . "\n";
            foreach ($inventory as $section => $rows) {
                if (!is_array($rows)) {
                    continue;
                }
                $output .= "\n" . strtoupper($section) . "\n";
                foreach ($rows as $row) {
                    foreach ($row as $name => $value) {
                        $output .= sprintf("%-16s %s\n", $name, Security::sanitizeOutput($value));
                    }
                    $output .= str_repeat('-', 60) . "\n";
                }
            }
        }
        if (isset($options['output'])) {
            Exporter::toFile($output, $options['output']);
        } else {
            echo $output;
        }
    }
}

final class NetworkAudit
{
    public static function run(array $options): void
    {
        if (isset($options['watch']) || isset($options['csv'])) {
            throw new InvalidArgumentException('Audit and lookup support one-shot text or JSON output');
        }

        if (isset($options['lookup']) && isset($options['audit'])) {
            throw new InvalidArgumentException('Select audit or lookup, not both');
        }

        if (isset($options['lookup'])) {
            $report = self::lookup($options['lookup']);
        } else {
            $options['tcp'] = true;
            $options['udp'] = true;
            $monitor = new TCPConnectionMonitor($options);
            $report = self::inspect($monitor->getConnections());
        }

        if (isset($options['json']) || isset($options['j']) || isset($options['ndjson'])) {
            $flags = JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE;
            if (!isset($options['ndjson'])) {
                $flags |= JSON_PRETTY_PRINT;
            }
            $output = json_encode($report, $flags) . "\n";
        } else {
            $output = self::render($report);
        }

        if (isset($options['output'])) {
            Exporter::toFile($output, $options['output']);
        } else {
            echo $output;
        }
    }

    public static function lookup(string $address): array
    {
        if (filter_var($address, FILTER_VALIDATE_IP) === false) {
            throw new InvalidArgumentException('Lookup requires a numeric IP address');
        }

        $family = filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
            ? 'IPv4'
            : 'IPv6';
        $routes = NetworkInventory::routes([]);
        $matches = self::matchingRoutes($address, $family, $routes);

        return [
            'mode' => 'lookup',
            'address' => $address,
            'family' => $family,
            'namespace' => @readlink('/proc/self/ns/net') ?: null,
            'scope' => 'Procfs destination-prefix candidates; not a kernel policy lookup',
            'matches' => $matches
        ];
    }

    public static function matchingRoutes(string $address, string $family, array $routes): array
    {
        $matches = [];

        foreach ($routes as $route) {
            if ($route['family'] !== $family) {
                continue;
            }

            $flags = hexdec($route['flags']);
            if (($flags & 1) === 0 || ($flags & 0x200) !== 0) {
                continue;
            }

            if (!IPUtils::ipInCidr($address, $route['destination'])) {
                continue;
            }

            $parts = explode('/', $route['destination'], 2);
            $route['prefix_length'] = (int)$parts[1];
            $matches[] = $route;
        }

        usort($matches, static function (array $left, array $right): int {
            $prefixOrder = $right['prefix_length'] <=> $left['prefix_length'];
            if ($prefixOrder !== 0) {
                return $prefixOrder;
            }

            return $left['metric'] <=> $right['metric'];
        });

        return $matches;
    }

    public static function inspect(array $connections): array
    {
        $bindings = [];
        $queues = [];
        $owners = [];
        $states = [];

        foreach ($connections as $connection) {
            $state = $connection['state'];
            $states[$state] = ($states[$state] ?? 0) + 1;

            if (self::isPassiveSocket($connection)) {
                $bindings[] = self::describeBinding($connection);
            }

            if ($connection['rx_queue'] > 0 || $connection['tx_queue'] > 0) {
                $queues[] = self::describeQueue($connection);
            }

            self::accumulateOwner($owners, $connection);
        }

        ksort($states);
        usort($bindings, static function (array $left, array $right): int {
            return $left['port'] <=> $right['port'];
        });
        usort($queues, static function (array $left, array $right): int {
            return $right['total'] <=> $left['total'];
        });
        uasort($owners, static function (array $left, array $right): int {
            return $right['sockets'] <=> $left['sockets'];
        });

        return [
            'mode' => 'audit',
            'namespace' => @readlink('/proc/self/ns/net') ?: null,
            'socket_count' => count($connections),
            'states' => $states,
            'bindings' => $bindings,
            'nonempty_queues' => $queues,
            'owners_by_uid' => array_values($owners),
            'scope' => 'Local socket observations; firewall reachability is not tested'
        ];
    }

    private static function isPassiveSocket(array $connection): bool
    {
        if ($connection['transport'] === 'TCP') {
            return $connection['state'] === 'LISTEN';
        }

        return $connection['transport'] === 'UDP'
            && $connection['state'] === 'UNCONNECTED';
    }

    public static function classifyAddress(string $address): string
    {
        $packed = inet_pton($address);
        if ($packed === false) {
            return 'invalid';
        }

        if ($packed === str_repeat("\0", strlen($packed))) {
            return 'wildcard';
        }

        if (IPUtils::ipInCidr($address, '127.0.0.0/8') || $packed === inet_pton('::1')) {
            return 'loopback';
        }

        if (strlen($packed) === 16 && substr($packed, 0, 12) === hex2bin('00000000000000000000ffff')) {
            return self::classifyAddress(inet_ntop(substr($packed, 12)));
        }

        if (IPUtils::ipInCidr($address, '169.254.0.0/16') || IPUtils::ipInCidr($address, 'fe80::/10')) {
            return 'link-local';
        }

        return 'specific-address';
    }

    private static function describeBinding(array $connection): array
    {
        return [
            'transport' => $connection['transport'],
            'family' => $connection['proto'],
            'address' => $connection['local_ip'],
            'port' => $connection['local_port'],
            'binding' => self::classifyAddress($connection['local_ip']),
            'uid' => $connection['uid'],
            'inode' => $connection['inode'],
            'process' => $connection['process']
        ];
    }

    private static function describeQueue(array $connection): array
    {
        return [
            'transport' => $connection['transport'],
            'state' => $connection['state'],
            'address' => $connection['local_ip'],
            'port' => $connection['local_port'],
            'rx' => $connection['rx_queue'],
            'tx' => $connection['tx_queue'],
            'total' => $connection['rx_queue'] + $connection['tx_queue'],
            'inode' => $connection['inode']
        ];
    }

    private static function accumulateOwner(array &$owners, array $connection): void
    {
        $uid = $connection['uid'];

        if (!isset($owners[$uid])) {
            $owners[$uid] = [
                'uid' => $uid,
                'sockets' => 0,
                'tcp' => 0,
                'udp' => 0,
                'passive' => 0
            ];
        }

        $owners[$uid]['sockets']++;
        $transport = strtolower($connection['transport']);
        $owners[$uid][$transport]++;

        if (self::isPassiveSocket($connection)) {
            $owners[$uid]['passive']++;
        }
    }

    private static function render(array $report): string
    {
        $output = "NETWORK " . strtoupper($report['mode']) . "\n";
        $output .= 'Namespace: ' . ($report['namespace'] ?? 'unknown') . "\n";
        $output .= $report['scope'] . "\n";

        if ($report['mode'] === 'lookup') {
            $output .= 'Destination: ' . $report['address'] . "\n";
            $output .= self::renderRows('Matching routes', $report['matches']);
            return $output;
        }

        $output .= 'Sockets: ' . $report['socket_count'] . "\n";
        $output .= self::renderRows('Passive bindings', $report['bindings']);
        $output .= self::renderRows('Nonempty kernel queues', $report['nonempty_queues']);
        $output .= self::renderRows('Socket counts by UID', $report['owners_by_uid']);
        $output .= "\nStates\n";

        foreach ($report['states'] as $state => $count) {
            $output .= sprintf("%-20s %d\n", $state, $count);
        }

        return $output;
    }

    private static function renderRows(string $heading, array $rows): string
    {
        $output = "\n" . $heading . "\n";
        $output .= str_repeat('-', 72) . "\n";

        if ($rows === []) {
            return $output . "No matching entries\n";
        }

        foreach ($rows as $row) {
            $fields = [];
            foreach ($row as $name => $value) {
                $fields[] = $name . '=' . Security::sanitizeOutput($value);
            }
            $output .= implode('  ', $fields) . "\n";
        }

        return $output;
    }
}

final class InterfaceTraffic
{
    public static function calculate(array $before, array $after, float $elapsed): array
    {
        if ($elapsed <= 0 || !is_finite($elapsed)) {
            throw new InvalidArgumentException('Sampling duration must be positive');
        }

        $previousInterfaces = [];
        foreach ($before as $interface) {
            $previousInterfaces[$interface['interface']] = $interface;
        }

        $results = [];
        foreach ($after as $interface) {
            $name = $interface['interface'];
            $previous = $previousInterfaces[$name] ?? null;
            $received = null;
            $transmitted = null;
            $status = 'new';

            if ($previous !== null) {
                $received = self::counterRate($previous['rx_bytes'], $interface['rx_bytes'], $elapsed);
                $transmitted = self::counterRate($previous['tx_bytes'], $interface['tx_bytes'], $elapsed);
                $status = ($received === null || $transmitted === null) ? 'counter-reset' : 'measured';
            }

            $results[] = [
                'interface' => $name,
                'rx_bytes_per_second' => $received,
                'tx_bytes_per_second' => $transmitted,
                'status' => $status
            ];
        }

        return $results;
    }

    private static function counterRate(int $previous, int $current, float $elapsed): ?float
    {
        if ($current < $previous || $previous < 0) {
            return null;
        }

        return ($current - $previous) / $elapsed;
    }

    public static function display(array $options): void
    {
        if (isset($options['watch']) || isset($options['csv'])) {
            throw new InvalidArgumentException('Traffic sampling supports one-shot table or JSON output');
        }

        $interval = Security::validateInteger($options['sample'] ?? 2, 1, 60);
        $before = NetworkInventory::interfaces();
        $started = hrtime(true);
        sleep($interval);
        $after = NetworkInventory::interfaces();
        $elapsed = (hrtime(true) - $started) / 1000000000;
        $results = self::calculate($before, $after, $elapsed);

        if (isset($options['json']) || isset($options['j']) || isset($options['ndjson'])) {
            $report = [
                'elapsed_seconds' => $elapsed,
                'interfaces' => $results
            ];
            $flags = JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE;
            if (!isset($options['ndjson'])) {
                $flags |= JSON_PRETTY_PRINT;
            }
            $output = json_encode($report, $flags) . "\n";
        } else {
            $output = sprintf("INTERFACE THROUGHPUT (%.3f seconds)\n", $elapsed);
            $output .= sprintf("%-20s %18s %18s %s\n", 'Interface', 'RX bytes/s', 'TX bytes/s', 'Status');
            foreach ($results as $result) {
                $received = self::formatRate($result['rx_bytes_per_second']);
                $transmitted = self::formatRate($result['tx_bytes_per_second']);
                $output .= sprintf(
                    "%-20s %18s %18s %s\n",
                    Security::sanitizeOutput($result['interface']),
                    $received,
                    $transmitted,
                    $result['status']
                );
            }
        }

        if (isset($options['output'])) {
            Exporter::toFile($output, $options['output']);
        } else {
            echo $output;
        }
    }

    private static function formatRate(?float $rate): string
    {
        if ($rate === null) {
            return 'unavailable';
        }

        return number_format($rate, 2, '.', '');
    }
}

final class RegressionTests
{
    private static function routeOrdering(): bool
    {
        $routes = [
            [
                'family' => 'IPv4',
                'destination' => '0.0.0.0/0',
                'flags' => '0001',
                'metric' => 10
            ],
            [
                'family' => 'IPv4',
                'destination' => '192.0.2.0/24',
                'flags' => '0001',
                'metric' => 100
            ],
            [
                'family' => 'IPv4',
                'destination' => '192.0.2.0/24',
                'flags' => '0001',
                'metric' => 20
            ],
            [
                'family' => 'IPv4',
                'destination' => '192.0.2.1/32',
                'flags' => '0201',
                'metric' => 0
            ]
        ];

        $matches = NetworkAudit::matchingRoutes('192.0.2.1', 'IPv4', $routes);

        if (count($matches) !== 3) {
            return false;
        }

        return $matches[0]['prefix_length'] === 24
            && $matches[0]['metric'] === 20
            && $matches[1]['metric'] === 100
            && $matches[2]['prefix_length'] === 0;
    }

    private static function auditAggregation(): bool
    {
        $socket = [
            'transport' => 'TCP',
            'proto' => 'IPv4',
            'state' => 'LISTEN',
            'local_ip' => '0.0.0.0',
            'local_port' => 8080,
            'uid' => 1000,
            'inode' => '12345',
            'process' => '',
            'rx_queue' => 2,
            'tx_queue' => 0
        ];

        $report = NetworkAudit::inspect([$socket]);

        return $report['socket_count'] === 1
            && $report['bindings'][0]['binding'] === 'wildcard'
            && $report['nonempty_queues'][0]['total'] === 2
            && $report['owners_by_uid'][0]['passive'] === 1;
    }

    public static function run(): void
    {
        $tests = [
            'IPv4 decoding' => IPUtils::hexToIpv4('0100007F') === '127.0.0.1',
            'IPv6 decoding' => IPUtils::hexToIpv6('00000000000000000000000001000000') === '::1',
            'IPv6 partial prefix match' => IPUtils::ipInCidr('2001:db8::1', '2001:db8::/65'),
            'IPv6 partial prefix rejection' => !IPUtils::ipInCidr('2001:db8:0:0:8000::1', '2001:db8::/65'),
            'IPv6 family mismatch' => !IPUtils::ipInCidr('::1', '127.0.0.1/0'),
            'IPv4 prefix match' => IPUtils::ipInCidr('192.0.2.7', '192.0.2.0/24'),
            'Empty JSON' => trim(OutputFormatter::formatJson([])) === '[]',
            'Wildcard classification' => NetworkAudit::classifyAddress('::') === 'wildcard',
            'Mapped loopback classification' => NetworkAudit::classifyAddress('::ffff:127.0.0.1') === 'loopback',
            'Link-local classification' => NetworkAudit::classifyAddress('fe80::1') === 'link-local',
            'Specific address classification' => NetworkAudit::classifyAddress('192.0.2.1') === 'specific-address',
            'Route candidate ordering' => self::routeOrdering(),
            'Audit aggregation' => self::auditAggregation(),
            'Empty audit' => NetworkAudit::inspect([])['socket_count'] === 0,
            'Empty route candidates' => NetworkAudit::matchingRoutes('192.0.2.1', 'IPv4', []) === [],
            'Traffic rate' => InterfaceTraffic::calculate([['interface' => 'eth0', 'rx_bytes' => 100, 'tx_bytes' => 200]], [['interface' => 'eth0', 'rx_bytes' => 300, 'tx_bytes' => 300]], 2.0)[0]['rx_bytes_per_second'] === 100.0,
            'Traffic counter reset' => InterfaceTraffic::calculate([['interface' => 'eth0', 'rx_bytes' => 100, 'tx_bytes' => 200]], [['interface' => 'eth0', 'rx_bytes' => 1, 'tx_bytes' => 2]], 2.0)[0]['status'] === 'counter-reset',
            'Empty CSV header' => str_starts_with(OutputFormatter::formatCsv([]), 'Protocol,')
        ];
        foreach ($tests as $name => $passed) {
            echo ($passed ? 'PASS' : 'FAIL') . "  $name\n";
        }
        if (in_array(false, $tests, true)) {
            throw new RuntimeException('Regression tests failed');
        }
    }
}

register_shutdown_function([ErrorHandler::class, 'handleShutdown']);

Application::run();
