use std::sync::OnceLock;

use clap::{Parser, ValueEnum};
use config::Config;
use serde::{Deserialize, Serialize};
use thiserror::Error;

static ARGS: OnceLock<CliArgs> = OnceLock::new();

#[derive(Error, Debug)]
pub enum SettingsError {
    #[error("Config file not found: {0}")]
    FileNotFound(String),

    #[error("Failed to build config: {0}")]
    BuildError(#[from] config::ConfigError),
}

#[derive(ValueEnum, Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[clap(rename_all = "lowercase")]
pub enum DnsMode {
    DoT,   // Использовать протокол DoT (DNS-over-TLS)
    DoQ,   // Использовать протокол DoQ (DNS-over-QUIC)
    DoH,   // Использовать протокол DoH (DNS-over-HTTPS)
    DoH3,  // Использовать протокол DoH3 (DNS-over-HTTP/3)
    Plain, // Использовать незашифрованный UDP/TCP DNS
}

#[derive(ValueEnum, Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[clap(rename_all = "lowercase")]
pub enum DnsProvider {
    Quad9,      // Использовать Quad9 DNS
    Google,     // Использовать Google DNS
    Cloudflare, // Использовать Cloudflare DNS
}

#[derive(ValueEnum, Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[clap(rename_all = "lowercase")]
pub enum DnsQType {
    Ipv4, // Запрашивать только записи типа A (IPv4)
    Ipv6, // Запрашивать только записи типа AAAA (IPv6)
    All,  // Запрашивать A и AAAA записи
}

#[derive(ValueEnum, Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[clap(rename_all = "lowercase")]
pub enum HttpSplitMode {
    None,     // Не использовать фрагментацию
    Fragment, // Разделять на фрагменты
}

#[derive(ValueEnum, Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[clap(rename_all = "lowercase")]
pub enum TlsSplitMode {
    None,   // Не использовать фрагментацию
    Sni,    // Фрагментировать SNI + окрестности
    Random, // Фрагментировать рандомными чанками
}

#[derive(ValueEnum, Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[clap(rename_all = "lowercase")]
pub enum TtlStrategy {
    None,   // Использовать стандартный системный TTL (без изменений)
    Custom, // Использовать конкретное значение TTL
}

#[derive(ValueEnum, Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[clap(rename_all = "lowercase")]
pub enum LogLevel {
    Off,   // Полностью отключить логирование
    Error, // Показывать критические сбои
    Warn,  // Показывать некритичные проблемы
    Info,  // Показывать основные события системы
    Debug, // Показывать детали реализации
    Trace, // Показывать максимальную детализацию
}

#[derive(Clone, Parser, Debug, Serialize, Deserialize)]
pub struct RawCliArgs {
    /// Путь к файлу конфигурации (YAML).
    #[arg(short = 'c', long = "config", help_heading = "APP")]
    #[serde(skip)]
    pub config_path: Option<std::path::PathBuf>,

    /// IP-адрес для прослушивания `HTTP/SOCKS`.
    #[arg(short = 'i', long = "ip", help_heading = "NETWORK")]
    #[serde(rename = "cli_args.ip", skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,

    /// Порт для для прослушивания `HTTP/SOCKS`.
    #[arg(short = 'p', long = "port", help_heading = "NETWORK")]
    #[serde(rename = "cli_args.port", skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,

    /// IP-адрес для прослушивания `MTProto`.
    #[arg(long = "mtp-ip", help_heading = "NETWORK")]
    #[serde(rename = "cli_args.mtp_ip", skip_serializing_if = "Option::is_none")]
    pub mtp_ip: Option<String>,

    /// Порт для для прослушивания `MTProto`.
    #[arg(long = "mtp-port", help_heading = "NETWORK")]
    #[serde(rename = "cli_args.mtp_port", skip_serializing_if = "Option::is_none")]
    pub mtp_port: Option<u16>,

    /// Включение прокси для `MTProto` (Telegram): "true", "false".
    #[arg(long = "mtp-proxy-enabled", help_heading = "NETWORK")]
    #[serde(rename = "cli_args.mtp_proxy_enabled", skip_serializing_if = "Option::is_none")]
    pub mtp_proxy_enabled: Option<bool>,

    /// Режим "тишины": не выводить ASCII-art (баннер) и информационные сообщения в терминал.
    #[arg(short = 's', long = "silent", num_args = 0..=1, default_missing_value = "true", value_parser = clap::value_parser!(bool), help_heading = "APP")]
    #[serde(rename = "cli_args.silent", skip_serializing_if = "Option::is_none")]
    pub silent: Option<bool>,

    /// Уровень детализации логов: "off", "error", "warn", "info", "debug", "trace".
    #[arg(short = 'l', long = "log-level", help_heading = "APP")]
    #[serde(rename = "cli_args.log_level", skip_serializing_if = "Option::is_none")]
    pub log_level: Option<LogLevel>,

    /// Режим работы `DNS`: "plain", "dot" (DNS-over-TLS), "doq" (DNS-over-QUIC), "doh" (DNS-over-HTTPS), "doh3" (DNS-over-HTTP/3).
    #[arg(value_enum, long = "dns-mode", help_heading = "DNS")]
    #[serde(rename = "cli_args.dns_mode", skip_serializing_if = "Option::is_none")]
    pub dns_mode: Option<DnsMode>,

    /// Провайдер `DNS`: "google", "cloudflare", "quad9".
    #[arg(value_enum, long = "dns-provider", help_heading = "DNS")]
    #[serde(rename = "cli_args.dns_provider", skip_serializing_if = "Option::is_none")]
    pub dns_provider: Option<DnsProvider>,

    /// Тип запрашиваемых записей: "ipv4", "ipv6", "all".
    #[arg(value_enum, long = "dns-qtype", help_heading = "DNS")]
    #[serde(rename = "cli_args.dns_qtype", skip_serializing_if = "Option::is_none")]
    pub dns_qtype: Option<DnsQType>,

    /// Способ фрагментации `HTTP`: "none", "fragment".
    #[arg(value_enum, long = "http-split-mode", help_heading = "HTTP")]
    #[serde(rename = "cli_args.http_split_mode", skip_serializing_if = "Option::is_none")]
    pub http_split_mode: Option<HttpSplitMode>,

    /// Способ фрагментации `TLS-ClientHello`: "none", "sni", "random".
    #[arg(value_enum, long = "tls-split-mode", help_heading = "HTTPS")]
    #[serde(rename = "cli_args.tls_split_mode", skip_serializing_if = "Option::is_none")]
    pub tls_split_mode: Option<TlsSplitMode>,

    /// Стратегия ограничения дистанции (TTL) для фейк-пакета: "none", "custom".
    #[arg(value_enum, long = "tls-fake-ttl-mode", help_heading = "HTTPS")]
    #[serde(rename = "cli_args.tls_fake_ttl_mode", skip_serializing_if = "Option::is_none")]
    pub tls_fake_ttl_mode: Option<TtlStrategy>,

    /// Количество хопов (прыжков), через которое фейк-пакет будет отброшен (для стратегии "custom").
    #[arg(long = "tls-fake-ttl-value", value_parser = clap::value_parser!(u8).range(0..=255), help_heading = "HTTPS")]
    #[serde(rename = "cli_args.tls_fake_ttl_value", skip_serializing_if = "Option::is_none")]
    pub tls_fake_ttl_value: Option<u8>,

    /// Динамическое изменение отпечатка (fingerprint) путем повышения энтропии TLS-Handshake (GREASE & Padding): "true", "false".
    #[arg(long = "tls-fingerprint-entropy", help_heading = "HTTPS")]
    #[serde(rename = "cli_args.tls_fingerprint_entropy", skip_serializing_if = "Option::is_none")]
    pub tls_fingerprint_entropy: Option<bool>,
}

impl From<RawCliArgs> for CliArgs {
    fn from(raw: RawCliArgs) -> Self {
        let default = CliArgs::default();

        Self {
            ip: raw.ip.unwrap_or(default.ip),
            port: raw.port.unwrap_or(default.port),
            mtp_ip: raw.mtp_ip.unwrap_or(default.mtp_ip),
            mtp_port: raw.mtp_port.unwrap_or(default.mtp_port),
            mtp_proxy_enabled: raw.mtp_proxy_enabled.unwrap_or(default.mtp_proxy_enabled),
            silent: raw.silent.unwrap_or(default.silent),
            log_level: raw.log_level.unwrap_or(default.log_level),
            dns_mode: raw.dns_mode.unwrap_or(default.dns_mode),
            dns_provider: raw.dns_provider.unwrap_or(default.dns_provider),
            dns_qtype: raw.dns_qtype.unwrap_or(default.dns_qtype),
            http_split_mode: raw.http_split_mode.unwrap_or(default.http_split_mode),
            tls_split_mode: raw.tls_split_mode.unwrap_or(default.tls_split_mode),
            tls_fake_ttl_mode: raw.tls_fake_ttl_mode.unwrap_or(default.tls_fake_ttl_mode),
            tls_fake_ttl_value: raw.tls_fake_ttl_value.unwrap_or(default.tls_fake_ttl_value),
            tls_fingerprint_entropy: raw.tls_fingerprint_entropy.unwrap_or(default.tls_fingerprint_entropy),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CliArgs {
    pub ip: String,
    pub port: u16,
    pub mtp_ip: String,
    pub mtp_port: u16,
    pub mtp_proxy_enabled: bool,
    pub silent: bool,
    pub log_level: LogLevel,
    pub dns_mode: DnsMode,
    pub dns_provider: DnsProvider,
    pub dns_qtype: DnsQType,
    pub http_split_mode: HttpSplitMode,
    pub tls_split_mode: TlsSplitMode,
    pub tls_fake_ttl_mode: TtlStrategy,
    pub tls_fake_ttl_value: u8,
    pub tls_fingerprint_entropy: bool,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            ip: "127.0.0.1".into(),
            port: 8080,
            mtp_ip: "127.0.0.1".into(),
            mtp_port: 1443,
            mtp_proxy_enabled: false,
            silent: false,
            log_level: LogLevel::Info,
            dns_mode: DnsMode::Plain,
            dns_provider: DnsProvider::Google,
            dns_qtype: DnsQType::Ipv4,
            http_split_mode: HttpSplitMode::None,
            tls_split_mode: TlsSplitMode::None,
            tls_fake_ttl_mode: TtlStrategy::None,
            tls_fake_ttl_value: 0,
            tls_fingerprint_entropy: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KeepaliveConfig {
    /// TCP Keepalive: время простоя (idle) перед отправкой первой проверки.
    pub time_secs: u64,
    /// TCP Keepalive: интервал между повторными проверками (если нет ответа).
    pub interval_secs: u64,
    /// TCP Keepalive: количество неудачных попыток до разрыва соединения.
    pub retries: u32,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            time_secs: 15,
            interval_secs: 5,
            retries: 3,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TlsFragmentationSniConfig {
    /// Jitter для первого фрагмента (мс).
    pub first_jitter_ms: (u64, u64),
    /// Jitter для критической зоны SNI (мс).
    pub chunk_jitter_ms: (u64, u64),
    /// Смещение (до/после) для критической зоны SNI (байт).
    pub sni_offset: (usize, usize),
    /// Диапазон размеров чанков для критической зоны SNI (байт).
    pub chunk_size: (usize, usize),
}

impl Default for TlsFragmentationSniConfig {
    fn default() -> Self {
        Self {
            first_jitter_ms: (1, 8),
            chunk_jitter_ms: (1, 5),
            sni_offset: (1, 5),
            chunk_size: (1, 6),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TlsFragmentationRandomConfig {
    /// Jitter для чанков (мс).
    pub chunk_jitter_ms: (u64, u64),
    /// Диапазон размеров чанков (байт).
    pub chunk_size: (usize, usize),
}

impl Default for TlsFragmentationRandomConfig {
    fn default() -> Self {
        Self {
            chunk_jitter_ms: (1, 5),
            chunk_size: (15, 55),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HttpFragmentationConfig {
    /// Jitter для первого фрагмента (мс).
    pub first_jitter_ms: (u64, u64),
    /// Jitter чанка для последующих данных (мс).
    pub chunk_jitter_ms: (u64, u64),
    /// Смещение первой части заголовка (байт).
    pub first_offset: (usize, usize),
    /// Диапазон размеров чанков для последующих данных (байт).
    pub chunk_size: (usize, usize),
}

impl Default for HttpFragmentationConfig {
    fn default() -> Self {
        Self {
            first_jitter_ms: (2, 6),
            chunk_jitter_ms: (1, 7),
            first_offset: (1, 5),
            chunk_size: (24, 148),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TlsClientHelloShapingConfig {
    /// Включение перемешивания Supported Groups и Supported Versions.
    pub shuffle_enabled: bool,
    /// Вероятность смены на верхний регистр каждой буквы в SNI (0.0 — 1.0).
    pub sni_case_ratio: f64,
    /// Вероятность замены type Padding на GREASE (0.0 — 1.0).
    pub grease_type_ratio: f64,
    /// Вероятность появления случайного байта в наполнении Padding (0.0 — 1.0).
    pub byte_entropy_ratio: f64,
    /// Вероятность выбора "легкого" профиля (0.0 — 1.0).
    pub light_profile_ratio: f64,
    /// Диапазон добавки (дельты) к размеру исходного TLS-ClientHello для легкого профиля (байт).
    pub light_client_hello_delta: (usize, usize),
    /// Диапазон добавки (дельты) к размеру исходного TLS-ClientHello для тяжелого профиля (байт).
    pub heavy_client_hello_delta: (usize, usize),
}

impl Default for TlsClientHelloShapingConfig {
    fn default() -> Self {
        Self {
            shuffle_enabled: true,
            sni_case_ratio: 0.1,
            grease_type_ratio: 0.15,
            byte_entropy_ratio: 0.15,
            light_profile_ratio: 0.75,
            light_client_hello_delta: (194, 520),
            heavy_client_hello_delta: (780, 1850),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct DnsResolverConfig {
    /// Количество записей в DNS-кеше.
    pub cache_size: u64,
    /// Минимальное время жизни успешной записи в кеше (сек).
    pub positive_min_ttl: u64,
    /// Максимальное время жизни успешной записи в кеше (сек).
    pub positive_max_ttl: u64,
    /// Максимальное время кеширования ошибок (сек).
    pub negative_max_ttl: u64,
    /// Не сохранять промежуточные CNAME-записи в ответе.
    pub preserve_intermediates: bool,
    /// Время ожидания ответа от одного DNS-сервера (сек).
    pub timeout: u64,
    /// Количество попыток запроса к одному серверу перед переключением на следующий.
    pub attempts: usize,
    /// Автоматически сортировать DNS-серверы по скорости ответа и надежности.
    pub server_ordering_strategy: ServerOrdStrategyConfig,
    /// Отправлять запрос параллельно сразу на указанное количество DNS-серверов.
    pub num_concurrent_reqs: usize,
    /// Повторять запрос по TCP, если по UDP пришла ошибка или обрезанный ответ (флаг TC).
    pub try_tcp_on_error: bool,
    /// Режим использования локального системного файла hosts.
    pub use_hosts_file: UseHostsFileConfig,
}

impl Default for DnsResolverConfig {
    fn default() -> Self {
        Self {
            cache_size: 1_024,
            positive_min_ttl: 30,
            positive_max_ttl: 600,
            negative_max_ttl: 30,
            preserve_intermediates: false,
            timeout: 2,
            attempts: 1,
            server_ordering_strategy: ServerOrdStrategyConfig::QueryStatistics,
            num_concurrent_reqs: 2,
            try_tcp_on_error: true,
            use_hosts_file: UseHostsFileConfig::Never,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TelegramProxyConfig {
    /// Время жизни кэша (сек).
    pub cache_ttl_sec: u64,
    /// Тайм-аут прогрева кэша (мс).
    pub cache_warmup_timeout_ms: u64,
    /// Тайм-аут установки TCP-соединения (мс).
    pub tcp_stream_timeout_ms: u64,
    /// Тайм-аут TLS-соединения (мс).
    pub tls_stream_timeout_ms: u64,
    /// Тайм-аут WebSocket-соединения (мс).
    pub ws_stream_timeout_ms: u64,
    /// Секретный ключ для `MTProxy` (32 hex-символа).
    pub secret: String,
}

impl Default for TelegramProxyConfig {
    fn default() -> Self {
        Self {
            cache_ttl_sec: 300,
            cache_warmup_timeout_ms: 800,
            tcp_stream_timeout_ms: 2000,
            tls_stream_timeout_ms: 2000,
            ws_stream_timeout_ms: 2000,
            secret: "0123456789abcdef0123456789abcdef".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerOrdStrategyConfig {
    QueryStatistics,
    UserProvidedOrder,
    RoundRobin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UseHostsFileConfig {
    Never,
    Always,
    Auto,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProxyEngineConfig {
    /// Размер буфера для чтения HTTP-заголовков и данных.
    pub buffer_capacity: usize,
    /// Предел неактивности TCP-соединения.
    pub tcp_idle_timeout_secs: u64,
    /// Тайм-аут на установку исходящего соединения (race-connect).
    pub connect_timeout_millis: u64,
    /// Лимит конкурентных соединений для предотвращения исчерпания файловых дескрипторов.
    /// На macOS (soft limit 256) значение 200 оставляет запас для системных нужд, предотвращая ошибку EMFILE (Too many open files).
    pub max_concurrent_connections: usize,
    /// Максимальное время жизни прокси-сессий.
    /// Предотвращает утечку дескрипторов и блокировку семафоров из-за зомби-соединений и зависших потоков.
    pub max_session_duration_secs: u64,
    /// Тайм-аут ожидания завершения активных соединений при остановке сервиса.
    /// Предотвращает бесконечное ожидание процесса при закрытии.
    pub shutdown_grace_period_secs: u64,
    /// Настройки TCP Keepalive.
    pub keepalive: KeepaliveConfig,
    /// Настройки DNS Resolver.
    pub dns_resolver: DnsResolverConfig,
    /// Настройки фрагментации HTTP-headers.
    pub http_fragmentation: HttpFragmentationConfig,
    /// Настройки SNI фрагментации TLS-ClientHello.
    pub tls_fragmentation_sni: TlsFragmentationSniConfig,
    /// Настройки Random фрагментации TLS-ClientHello.
    pub tls_fragmentation_random: TlsFragmentationRandomConfig,
    /// Настройки формирования TLS-ClientHello.
    pub tls_client_hello_shaping: TlsClientHelloShapingConfig,
    /// Настройки MTProto-прокси для Telegram
    pub telegram: TelegramProxyConfig,
}

impl Default for ProxyEngineConfig {
    fn default() -> Self {
        Self {
            buffer_capacity: 2048,
            tcp_idle_timeout_secs: 120,
            connect_timeout_millis: 3000,
            max_concurrent_connections: 200,
            max_session_duration_secs: 300,
            shutdown_grace_period_secs: 5,
            keepalive: KeepaliveConfig::default(),
            telegram: TelegramProxyConfig::default(),
            dns_resolver: DnsResolverConfig::default(),
            http_fragmentation: HttpFragmentationConfig::default(),
            tls_fragmentation_sni: TlsFragmentationSniConfig::default(),
            tls_fragmentation_random: TlsFragmentationRandomConfig::default(),
            tls_client_hello_shaping: TlsClientHelloShapingConfig::default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Settings {
    /// CLI-аргументы.
    pub cli_args: CliArgs,
    /// Параметры работы прокси-движка.
    pub proxy_engine: ProxyEngineConfig,
}

impl Settings {
    pub fn new() -> Result<Self, SettingsError> {
        let cli_args = RawCliArgs::parse();

        let mut builder = Config::builder().add_source(Config::try_from(&Settings {
            cli_args: CliArgs::default(),
            proxy_engine: ProxyEngineConfig::default(),
        })?);

        if let Some(ref path) = cli_args.config_path {
            if !path.exists() {
                let absolute_path = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                return Err(SettingsError::FileNotFound(format!(
                    "Configuration file not found at: \"{}\".",
                    absolute_path.display()
                )));
            }
            builder = builder.add_source(config::File::from(path.clone()));
        }

        let settings: Self = builder
            .add_source(Config::try_from(&cli_args)?)
            .build()?
            .try_deserialize()?;

        let _ = ARGS.set(settings.cli_args.clone());

        Ok(settings)
    }

    /// Проверка режима --silent (для макроса)
    pub fn is_silent() -> bool {
        ARGS.get().is_some_and(|cli_args| cli_args.silent)
    }
}
