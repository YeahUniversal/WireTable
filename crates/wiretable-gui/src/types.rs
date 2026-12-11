use std::path::PathBuf;
use wiretable_core::desktop::DesktopApp;
use wiretable_ipc::{LogEntry, TunnelBackend, TunnelMode, TunnelStatus};

use crate::updater::UpdateState;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Tab {
    Dashboard,
    ConfigSettings,
    Logs,
    Settings,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ConfigSubTab {
    RoutingRules,
    Editor,
    RawEditor,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum RulesCategory {
    Applications,
    Folders,
    IpRanges,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TrafficSample {
    pub rx_rate: f64,
    pub tx_rate: f64,
}

pub enum GuiCommand {
    Connect(Option<String>),
    Disconnect,
    SelectProfile(String),
    ImportProfile(String, Option<TunnelMode>),
    ImportPayload(String, Option<TunnelMode>),
    DuplicateProfile(String),
    RenameProfile(String, String),
    DeleteProfile(String),
    SetMode(Option<String>, TunnelMode),
    AddApp(Option<String>, String),
    RemoveApp(Option<String>, String),
    AddFolder(Option<String>, PathBuf),
    RemoveFolder(Option<String>, PathBuf),
    AddIp(Option<String>, String),
    RemoveIp(Option<String>, String),
    RefreshStatus,
    SilentRefresh,
    FetchLogs(Option<String>),
    SetLogLevel(String),
    SetAutoConnect(bool),
    SetTunnelBackend(TunnelBackend),
    GetConfigContent(String),
    SaveConfigContent(String, String),
}

pub enum GuiEvent {
    StatusUpdate(TunnelStatus),
    DaemonConnected(bool),
    Notification(String, bool),
    LogsReceived(Vec<LogEntry>),
    ConfigContentReceived(String, String),
    ConfigSaved,
    ServiceStatus(String),
    DesktopAppsScanned(Vec<DesktopApp>),
    UpdateCheckFinished(UpdateState),
    ActionFinished,
}
