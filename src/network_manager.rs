use crate::settings::CliArgs;
use crate::silent;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;
use thiserror::Error;
#[cfg(target_os = "windows")]
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
};
#[cfg(target_os = "windows")]
use winreg::RegKey;
#[cfg(target_os = "windows")]
use winreg::enums::*;

#[derive(Error, Debug)]
pub enum NetworkError {
    #[error("Active network interface not found")]
    InterfaceNotFound,

    #[error("Command execution failed: {0}")]
    CommandFailed(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("UTF-8 decoding error: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

pub struct NetworkManager;

impl NetworkManager {
    /// Установка режима работы системного прокси (вкл/выкл)
    #[cfg(target_os = "macos")]
    pub fn set_proxy_mode(cli_args: &CliArgs, enable: bool) -> Result<(), NetworkError> {
        let interface = Self::detect_active_interface()?;
        let proxy_ip = &cli_args.ip;
        let proxy_port = cli_args.port.to_string();

        let run_cmd = |args: &[&str]| -> Result<(), NetworkError> {
            let status = Command::new("networksetup").args(args).status()?;
            if !status.success() {
                return Err(NetworkError::CommandFailed(format!("Command {:?} failed", args[0])));
            }
            Ok(())
        };

        if enable {
            silent!("\nProxy setup for [{interface}]");
            run_cmd(&["-setwebproxy", &interface, proxy_ip, &proxy_port])?;
            silent!(" ├─ HTTP proxy:  [Enabled]");
            run_cmd(&["-setsecurewebproxy", &interface, proxy_ip, &proxy_port])?;
            silent!(" ├─ HTTPS proxy: [Enabled]");
            run_cmd(&["-setsocksfirewallproxy", &interface, proxy_ip, &proxy_port])?;
            silent!(" └─ SOCKS proxy: [Enabled]");
            silent!("\nPress `CTRL+C` to stop proxy\n");
        } else {
            run_cmd(&["-setwebproxystate", &interface, "off"])?;
            run_cmd(&["-setsecurewebproxystate", &interface, "off"])?;
            run_cmd(&["-setsocksfirewallproxystate", &interface, "off"])?;
            silent!("\nProxy configuration for [{interface}] has been [Disabled]\n");
        }

        Ok(())
    }

    /// Поиск активного интерфейса
    #[cfg(target_os = "macos")]
    fn detect_active_interface() -> Result<String, NetworkError> {
        let cmd = "networksetup -listnetworkserviceorder | grep -B 1 $(route -n get default | grep interface | awk '{print $2}') | head -n 1 | cut -d ' ' -f 2-";
        let output = Command::new("sh").arg("-c").arg(cmd).output()?;
        let name = String::from_utf8_lossy(&output.stdout).trim().to_string();

        if name.is_empty() {
            return Err(NetworkError::InterfaceNotFound);
        }

        Ok(name)
    }

    /// Установка режима работы системного прокси (вкл/выкл)
    #[cfg(target_os = "windows")]
    pub fn set_proxy_mode(cli_args: &CliArgs, enable: bool) -> Result<(), NetworkError> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let key = hkcu
            .open_subkey_with_flags(path, KEY_WRITE)
            .map_err(|err| NetworkError::CommandFailed(err.to_string()))?;

        if enable {
            silent!("\nProxy setup for Windows System");
            let addr = format!("{}:{}", cli_args.ip, cli_args.port);
            let proxy_addr = format!("http={0};https={0};socks={0}", addr);

            key.set_value("ProxyEnable", &1u32)
                .map_err(|err| NetworkError::CommandFailed(err.to_string()))?;
            key.set_value("ProxyServer", &proxy_addr)
                .map_err(|err| NetworkError::CommandFailed(err.to_string()))?;
            silent!(" └─ HTTP/HTTPS/SOCKS proxy: [Enabled]");
        } else {
            key.set_value("ProxyEnable", &0u32)
                .map_err(|err| NetworkError::CommandFailed(err.to_string()))?;
            silent!("\nProxy configuration has been [Disabled]");
        }

        unsafe {
            InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
            InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
        }

        if enable {
            silent!("\nPress `CTRL+C` to stop proxy\n");
        } else {
            silent!("\n");
        }

        Ok(())
    }

    /// Поиск активного интерфейса
    #[cfg(target_os = "windows")]
    fn detect_active_interface() -> Result<String, NetworkError> {
        Ok("Windows System Proxy".to_string())
    }

    /// Установка режима работы системного прокси (вкл/выкл)
    #[cfg(target_os = "linux")]
    pub fn set_proxy_mode(cli_args: &CliArgs, enable: bool) -> Result<(), NetworkError> {
        let run_gsettings = |args: &[&str]| -> Result<(), NetworkError> {
            let status = Command::new("gsettings").args(args).status()?;
            if !status.success() {
                return Err(NetworkError::CommandFailed("gsettings failed".to_string()));
            }
            Ok(())
        };

        let ip = &cli_args.ip;
        let port_str = cli_args.port.to_string(); // gsettings примет это как аргумент командной строки

        if enable {
            silent!("\nProxy setup for [System-wide GNOME/Linux]");
            run_gsettings(&["set", "org.gnome.system.proxy.http", "host", ip])?;
            run_gsettings(&["set", "org.gnome.system.proxy.http", "port", &port_str])?;
            run_gsettings(&["set", "org.gnome.system.proxy.https", "host", ip])?;
            run_gsettings(&["set", "org.gnome.system.proxy.https", "port", &port_str])?;
            run_gsettings(&["set", "org.gnome.system.proxy.socks", "host", ip])?;
            run_gsettings(&["set", "org.gnome.system.proxy.socks", "port", &port_str])?;
            run_gsettings(&["set", "org.gnome.system.proxy", "mode", "manual"])?;
            silent!(" ├─ HTTP proxy:  [Enabled]");
            silent!(" ├─ HTTPS proxy: [Enabled]");
            silent!(" └─ SOCKS proxy: [Enabled]");
            silent!("\nPress `CTRL+C` to stop proxy\n");
        } else {
            run_gsettings(&["set", "org.gnome.system.proxy", "mode", "none"])?;
            silent!("\nProxy configuration has been [Disabled]\n");
        }

        Ok(())
    }

    /// Поиск активного интерфейса
    #[cfg(target_os = "linux")]
    fn detect_active_interface() -> Result<String, NetworkError> {
        let cmd = "ip route get 8.8.8.8 | grep -oP 'dev \\K\\S+'";
        let output = Command::new("sh").arg("-c").arg(cmd).output()?;
        let name = String::from_utf8_lossy(&output.stdout).trim().to_string();

        if name.is_empty() {
            return Err(NetworkError::InterfaceNotFound);
        }
        Ok(name)
    }
}
