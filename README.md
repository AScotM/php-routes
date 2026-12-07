# php-routes

**Linux network observability, socket inspection and routing analysis in PHP.**

Version: 3.3.0 | License: GPL-3.0 | Platform: Linux | PHP: 8.0+

## Overview

php-routes is a standalone command-line utility for inspecting Linux networking state directly through procfs. It combines TCP and UDP socket inspection, process correlation, routing inventory, interface statistics, traffic sampling and socket auditing in a class-based PHP implementation.

The application does not require Composer packages or a web server. It is intended for system administration, troubleshooting, infrastructure observability and network diagnostics.

## Features

- IPv4 and IPv6 TCP/UDP socket inspection.
- TCP state, port, address and CIDR filtering.
- Socket inode-to-process correlation through `/proc/<pid>/fd`.
- IPv4 and IPv6 routing table inspection and destination-prefix lookup.
- Network interface counters and sampled RX/TX throughput.
- Socket binding exposure and queue-pressure analysis.
- Continuous connection monitoring and bounded connection history.
- Configurable caches, resource limits and performance diagnostics.
- ANSI terminal rendering, JSON, CSV and NDJSON output.
- File export, logging and built-in regression tests.

## Requirements

- Linux with accessible procfs.
- PHP CLI 8.0 or newer; a maintained, security-patched distribution build is recommended.
- Optional POSIX and PCNTL extensions for privilege detection and signal handling.
- Elevated privileges may be needed for complete process attribution. Ordinary socket and routing inspection should be attempted without root first.

## Installation

```bash
chmod +x main.php
php -l main.php
php main.php --self-test
php main.php --version
php main.php --help
```

On RPM-based distributions, install the CLI runtime if necessary:

```bash
sudo dnf install php-cli
```

## Usage

### Socket inspection

```bash
php main.php
php main.php --tcp --udp
php main.php --udp
php main.php --listen --processes
php main.php --established
php main.php --port=443
php main.php --ipv4
php main.php --ipv6
php main.php --local-ip=192.168.0.0/16
php main.php --remote-ip=2001:db8::/65
php main.php --count
php main.php --stats
```

TCP is the default transport. `--udp` selects UDP; combining it with `--tcp` includes both transports. TCP state filters include `--listen`, `--established`, `--timewait`, `--closewait` and `--finwait`.

### Routing and interfaces

```bash
php main.php --routes
php main.php --interfaces
php main.php --routes --interfaces --json
php main.php --lookup=192.168.1.1
php main.php --lookup=2001:db8::1
```

Route lookup reports matching procfs-derived route candidates. It is not equivalent to a complete kernel policy-routing lookup.

### Traffic sampling

```bash
php main.php --traffic --sample=3
php main.php --traffic --sample=5 --json
```

Traffic sampling calculates bytes per second from successive interface counters and monotonic elapsed time. Counter resets and newly observed interfaces are reported without inventing a rate. The sampling interval is 1–60 seconds (default: 2). Traffic sampling is a one-shot operation, not a watch or CSV mode.

### Socket audit

```bash
php main.php --audit
php main.php --audit --processes
php main.php --audit --json
```

Binding classification and queue information support local exposure assessment. A wildcard listener does not prove that a service is reachable through a firewall or from another network.

### Continuous monitoring

```bash
php main.php --watch=5 --no-processes
php main.php --watch=5 --processes
php main.php --watch=5 --ndjson
```

Use the equals sign for the optional watch interval. Process scanning can increase CPU and filesystem activity; disable it when attribution is unnecessary.

### Export and diagnostics

```bash
php main.php --json --stats --output=connections.json
php main.php --csv --output=connections.csv
php main.php --ndjson
php main.php --verbose
php main.php --debug --log-file=network.log
php main.php --no-color
```

JSON with `--stats` includes connection statistics and metadata. NDJSON emits compact snapshots. Diagnostic messages use stderr. Use `--help` for the complete option list.

## Configuration

Configuration can be supplied through a JSON file or an environment file:

```bash
php main.php --config=config.json
php main.php --env-file=monitor.env
```

Example `config.json`:

```json
{
  "refresh_interval": 5,
  "process_cache_ttl": 5,
  "connection_cache_ttl": 1,
  "max_connections_per_scan": 20000,
  "max_process_scan_time": 10,
  "max_history": 1000,
  "colors_enabled": true,
  "log_level": "WARNING"
}
```

Example `monitor.env`:

```dotenv
TCP_MONITOR_MAX_CONNECTIONS_PER_SCAN=20000
TCP_MONITOR_PROCESS_CACHE_TTL=5
TCP_MONITOR_LOG_LEVEL=WARNING
```

Configuration limits bound resource consumption but do not guarantee that every socket or process is visible during a scan.

## Architecture

| Component | Responsibility |
| --- | --- |
| Security, InputValidator | Path restrictions, sanitization and input validation |
| Config | Configuration and resource limits |
| RateLimiter | Request frequency control |
| PerformanceTracker | Timing, operation and memory metrics |
| Logger, ErrorHandler | Diagnostics and failure handling |
| ProcessCache | Socket inode-to-process mapping |
| IPUtils | Address decoding and CIDR matching |
| ConnectionCache | Socket table parsing and caching |
| ConnectionFilter | Connection selection |
| ConnectionHistory | Bounded historical tracking |
| OutputFormatter | Terminal and structured serialization |
| TCPConnectionMonitor | Socket collection orchestration |
| ConnectionWatcher, SignalHandler | Continuous observation and signal handling |
| NetworkInventory | Routing and interface inventory |
| NetworkAudit | Socket auditing and route candidates |
| InterfaceTraffic | Counter-based throughput measurement |
| OptionParser, Application | CLI validation and execution dispatch |
| Exporter, TempFileRegistry | File export and temporary-file lifecycle |
| RegressionTests | Built-in correctness checks |

## Kernel interfaces

| Interface | Purpose |
| --- | --- |
| `/proc/net/tcp`, `/proc/net/tcp6` | TCP socket tables |
| `/proc/net/udp`, `/proc/net/udp6` | UDP socket tables |
| `/proc/net/route` | IPv4 routing inventory |
| `/proc/net/ipv6_route` | IPv6 routing inventory |
| `/proc/net/dev` | Interface counters |
| `/proc/<pid>/fd`, `/proc/<pid>/comm` | Process attribution |

## Security and operational limitations

The utility is designed for local CLI execution. It includes input validation, bounded reads, output sanitization and resource monitoring. These measures are not a substitute for an independent security audit or patched PHP runtime.

- Procfs snapshots are not atomic; sockets and processes can disappear or change during collection.
- Process attribution is best-effort and depends on permissions, namespace visibility and cache freshness.
- Routing inventory does not implement full Netlink policy-routing resolution.
- Interface throughput is sampled aggregate traffic, not per-flow bandwidth.
- Socket binding classification does not establish firewall reachability.
- Exports and logs may contain sensitive infrastructure information. Protect them with appropriate filesystem permissions.
- Use trusted configuration files and output destinations, particularly when running with elevated privileges.

Check runtime security updates using distribution advisories. On RPM-based systems:

```bash
php -v
rpm -q php-cli php-common
dnf updateinfo list --security --available
```

## Testing

```bash
php -l main.php
php main.php --self-test
php main.php --json > snapshot.json
php main.php --routes --interfaces --json
php main.php --traffic --sample=1 --json
```

The built-in tests cover selected address, CIDR, serialization and network analysis behavior. Live results depend on the host kernel, permissions and network configuration.

## License

Distributed under the GNU General Public License, version 3. See `LICENSE` for the complete license text.
