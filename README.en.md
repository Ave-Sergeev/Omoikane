## Omoikane

---

[Русский](https://github.com/Ave-Sergeev/Omoikane/blob/main/README.md) | [English](https://github.com/Ave-Sergeev/Omoikane/blob/main/README.en.md)

### Description

A cross-platform tool for maintaining access to network resources in environments with Deep Packet Inspection (DPI) and active traffic filtering.

Key Features:
- **Fully Open Source**. Transparent logic enabling independent security audits.
- **Zero External Dependencies**. A single lightweight binary requiring no third-party libraries.
- **Rootless Operation**. No superuser privileges required to run and operate the utility.
- **Flexible Configuration**. Supports multiple ways to configure the proxy engine.
- **Automatic system proxy configuration**. Automatically configures the system proxy for HTTP/HTTPS/SOCKS upon startup.
- **Local Processing**. Traffic modification occurs exclusively on the user's device.
- **As-Is Payload Transmission**. Only the session initialization phase is modified; the actual payload remains untouched.
- **DNS Protection**. Support for DoT, DoQ, DoH, and DoH3 protocols protects queries against interception and DNS spoofing.
- **Signature Analysis Protection**. Dynamic session fingerprint randomization (experimental feature).
- **Zero Data Retention Policy**. No collection or storage of any user data, sessions, or transmitted traffic.
- **Low Resource Footprint**. Minimal CPU and RAM usage on the user's device.
- **Cross-Platform**. Pre-built binaries available for major operating systems: macOS, Windows, and Linux.

Supported Platforms:
- **macOS**  
  Apple Silicon (`aarch64-apple-darwin`) & Intel (`x86_64-apple-darwin`).
  Status: Tested and verified stable on macOS (Apple Silicon).
- **Windows**  
  Windows 7, 8, 10, 11 on Intel/AMD processors (`x86_64-pc-windows-msvc`).
  Status: Tested and verified stable on Windows 10.
- **Linux**  
  Ubuntu, Debian, CentOS, Fedora, Alpine, and Arch distributions (`x86_64-unknown-linux-musl`).
  Status: Tested and verified stable on Ubuntu.

### Quick Start

The fastest way to get started is to download the pre-compiled binary for your system:
1. Go to the [Releases](https://github.com/Ave-Sergeev/Omoikane/releases) page.
2. Download the version for your OS.
3. Extract the archive and move the binary to a location of your choice. Run it from [the terminal](#cli-usage-examples).

⚠️ Note ⚠️  
When launching the utility for the first time, macOS may display a "unverified developer" warning. This is standard macOS behavior for third-party software — simply allow the app to run in the settings ("Privacy & Security" section).

### About

**Main Objective**:  
Maintaining the resilience of TCP connections against Deep Packet Inspection (DPI) at intermediate network nodes through TCP stream fragmentation and packet structure manipulation. This includes the implementation of defense mechanisms against DNS Spoofing and Cache Poisoning attacks, as well as dynamic session fingerprinting.

**Current State**:  
Active Research & PoC 🦀  
Despite its `Proof of Concept` status, the tool is fully functional and ready for use.  
Key traffic manipulation mechanisms are already implemented and operate stably in the target environment. However, the architecture and individual components are still undergoing active development and optimization.

**Disclaimer**:  
This software was developed as part of a Master's thesis and is strictly for research purposes.  
The development is presented as a `Proof of Concept` (PoC) to investigate mechanisms for ensuring communication resilience when passing through nodes with Deep Packet Inspection (DPI).

The software is provided on an `as is` basis. Its use is permitted for educational and informational purposes only.  
The author makes no guarantees regarding the tool's performance under specific conditions and bears no responsibility for any direct or indirect damage resulting from the use of this software.

**Development Note**:  
This repository does not strictly follow formal industry standards for Git history (Best Practices).  
Commit history has been intentionally simplified by the author.

**Symbolism**:  
The project is named after a Japanese mythological god of intellect, wisdom, and strategy, who restored light to the world by finding a "clever way" where direct action had failed.

### Building from Source

Environment setup and build instructions can be found in the [development notes](https://github.com/Ave-Sergeev/Omoikane/blob/main/DEVELOPMENT.md).

### Configuration

The service configuration is flexible and supports two priority levels:  
- CLI Arguments — used for quick startup and overriding key parameters. These have the highest priority.
- Configuration File (config.yaml) — intended for fine-tuning internal proxy-engine parameters that rarely require immediate changes. A configuration template with example settings (config_example.yaml) is located in the project root.

**Available CLI Arguments**:  
You can view the full list of available flags and their descriptions by running the `--help` command in your terminal.  
If an argument is not explicitly provided, values from config.yaml or default settings will be used.  

- `APP`
  - `--config` - Path to the configuration file (YAML). (Default: `not set`)
  - `--silent` - Hides the ASCII-art (banner) and informational messages in the terminal: 'true', 'false'. (Default: `false`)
  - `--log-level` - Logging verbosity level: `off`, `error`, `warn`, `info`, `debug`, `trace`. (Default: `info`)
- `NETWORK`
  - `--ip` - IPv4 address to listen on for incoming HTTP/SOCKS connections. (Default: `127.0.0.1`)
  - `--port` - Port to listen on for incoming HTTP/SOCKS connections. (Default: `8080`, range: `0-65535`)
  - `--mtp-ip` - IPv4 address to listen on for incoming MTProto connections. (Default: `127.0.0.1`)
  - `--mtp-port` - Port to listen on for incoming MTProto connections. (Default: `1443`, range: `0-65535`)
- `MTPROTO`
  - `--mtp-proxy` - Enable MTProto proxy for Telegram: `true`, `false`. (По умолчанию: `false`)
- `DNS`
  - `--dns-mode` - DNS operation mode: `plain`, `dot`, `doq`, `doh`, `doh3`. (Default: `plain`)
  - `--dns-qtype` - DNS record query type: `ipv4`, `ipv6`, `all`. (Default: `ipv4`)
  - `--dns-provider` - Provider used for dns-mode: `google`, `cloudflare`, `quad9`. (Default: `google`)
- `HTTP`
  - `--http-split-mode` - HTTP request fragmentation: `none`, `fragment`. (Default: `none`)
- `HTTPS (TLS)`
  - `--tls-split-mode` - TLS ClientHello fragmentation: `none`, `sni`, `random`. (Default: `none`)
  - `--tls-fake-ttl-mode` - Distance limiting strategy (TTL) for fake packets: `none`, `custom`. (Default: `none`)
  - `--tls-fake-ttl-value` - The number of hops for the 'custom' strategy after which the fake packet will be dropped. (Default: `0`, range: `0-255`)
  - `--tls-fingerprint-entropy` - Dynamic modification of the session fingerprint by increasing TLS-Handshake entropy (GREASE & Padding): `true`, `false`. (Default: `false`)

### CLI Usage Examples

All parameters have default values. If no arguments are provided, the standard settings will be used.  
Network conditions vary by provider. If the default settings do not yield the desired results, you should experiment with CLI arguments and parameters in the config.yaml file to find the optimal combination for your specific case.

- **Silent Mode:** Suppresses banner output and informational messages. Recommended for background processes or service mode.
  > ./<path_to_binary_file> --silent true

- **Basic Mode:** Traffic passes through without modifications, using the plain DNS resolver.
  Minimalist launch (uses default parameters):
    > ./<path_to_binary_file>

  Full command (explicitly defined parameters):
    > ./<path_to_binary_file> -i 127.0.0.1 -p 8080 --dns-mode plain --log-level info --http-split-mode none --tls-split-mode none --tls-fake-ttl-mode none

- **Moderate Mode:** Enables packet fragmentation and Cloudflare DNS-over-TLS (IPv4) to bypass simple restrictions.
  > ./<path_to_binary_file> --dns-mode dot --dns-provider cloudflare --http-split-mode fragment --tls-split-mode random

- **Maximum Mode:** Using Cloudflare DNS-over-HTTPS (IPv4), packet fragmentation, custom TTL adjustment, and fingerprint modification.
  > ./<path_to_binary_file> --dns-mode doh --dns-provider cloudflare --http-split-mode fragment --tls-split-mode sni --tls-fake-ttl-mode custom --tls-fake-ttl-value 1 --tls-fingerprint-entropy true

### Implementation Details

Architecture description and key project algorithms can be found in the [development notes](https://github.com/Ave-Sergeev/Omoikane/blob/main/DEVELOPMENT.md).

### License

The source code of this project is distributed under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0).  
This allows for the use, copying, and modification of the code for educational and research purposes.  

### Support the Project

If you found something interesting or useful in this project, or if you simply liked the code, feel free to give it a ⭐ star as a token of appreciation.
