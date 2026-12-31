//! Catalogue of WebExtension API permissions. Descriptions say what a permission makes
//! possible. They never claim that an extension did it.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    /// One step less urgent.
    #[must_use]
    pub fn lowered(self) -> Self {
        match self {
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low | Self::Info => Self::Info,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    BrowserControl,
    BrowsingData,
    Device,
    Files,
    Identity,
    Interface,
    Network,
    PersonalData,
    Storage,
    System,
    Tabs,
    Unrecognized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionInfo {
    pub name: &'static str,
    pub title: &'static str,
    pub category: Category,
    pub sensitivity: Severity,
    pub capability: &'static str,
    pub resource: &'static str,
}

const fn p(
    name: &'static str,
    title: &'static str,
    category: Category,
    sensitivity: Severity,
    capability: &'static str,
    resource: &'static str,
) -> PermissionInfo {
    PermissionInfo { name, title, category, sensitivity, capability, resource }
}

/// Sorted by name for binary search.
#[rustfmt::skip]
pub static CATALOGUE: &[PermissionInfo] = &[
    p("activeTab", "Current tab on click", Category::Tabs, Severity::Low, "Could read and change the current tab, only after you activate the extension.", "Current tab"),
    p("alarms", "Timers", Category::System, Severity::Info, "Could run code on a schedule.", "Timers"),
    p("audioCapture", "Microphone capture", Category::Device, Severity::High, "Could record audio.", "Microphone"),
    p("background", "Keep running", Category::System, Severity::Low, "Could keep the browser running in the background.", "Browser process"),
    p("bookmarks", "Bookmarks", Category::BrowsingData, Severity::Medium, "Could read and change bookmarks.", "Bookmarks"),
    p("browserSettings", "Browser settings", Category::BrowserControl, Severity::Medium, "Could change some browser settings.", "Browser settings"),
    p("browsingData", "Clear browsing data", Category::BrowserControl, Severity::Medium, "Could delete history, cookies and cached data.", "Browsing data"),
    p("captivePortal", "Captive portal state", Category::System, Severity::Low, "Could see whether the network needs a sign-in.", "Network state"),
    p("certificateProvider", "Client certificates", Category::Identity, Severity::High, "Could supply certificates for sign-in.", "Certificates"),
    p("clipboardRead", "Read clipboard", Category::PersonalData, Severity::High, "Could read copied text and images.", "Clipboard"),
    p("clipboardWrite", "Write clipboard", Category::PersonalData, Severity::Low, "Could replace the clipboard contents.", "Clipboard"),
    p("contentSettings", "Site settings", Category::BrowserControl, Severity::Medium, "Could change per-site settings such as camera or script access.", "Site settings"),
    p("contextMenus", "Context menu items", Category::Interface, Severity::Info, "Could add context menu items.", "Context menu"),
    p("contextualIdentities", "Container tabs", Category::Identity, Severity::Medium, "Could list and change container tabs.", "Container tabs"),
    p("cookies", "Cookies", Category::Identity, Severity::High, "Could read and change cookies on sites it can access.", "Cookies"),
    p("debugger", "Browser debugger", Category::BrowserControl, Severity::High, "Could inspect and control pages, including their network traffic.", "All page activity"),
    p("declarativeContent", "Page state rules", Category::Interface, Severity::Info, "Could react to page content without reading it.", "Page state"),
    p("declarativeNetRequest", "Block requests by rule", Category::Network, Severity::Medium, "Could block or redirect requests with fixed rules.", "Network requests"),
    p("declarativeNetRequestFeedback", "Request rule matches", Category::Network, Severity::Medium, "Could see which requests matched its rules.", "Network requests"),
    p("declarativeNetRequestWithHostAccess", "Request rules on allowed sites", Category::Network, Severity::Medium, "Could block, redirect or change requests on sites it can access.", "Network requests"),
    p("desktopCapture", "Screen capture", Category::Device, Severity::High, "Could capture the screen after you agree.", "Screen"),
    p("devtools", "Developer tools", Category::BrowserControl, Severity::Medium, "Could extend developer tools and inspect pages there.", "Developer tools"),
    p("dns", "DNS lookups", Category::Network, Severity::Low, "Could look up domain names.", "Network"),
    p("downloads", "Downloads", Category::Files, Severity::Medium, "Could start, read and manage downloads.", "Downloads"),
    p("downloads.open", "Open downloads", Category::Files, Severity::Medium, "Could open downloaded files.", "Downloads"),
    p("downloads.ui", "Downloads interface", Category::Interface, Severity::Low, "Could hide the downloads interface.", "Downloads"),
    p("enterprise.deviceAttributes", "Managed device details", Category::Identity, Severity::Medium, "Could read managed device identifiers.", "Device identity"),
    p("favicon", "Site icons", Category::BrowsingData, Severity::Low, "Could read site icons, which can reveal visited sites.", "Site icons"),
    p("fileBrowserHandler", "File browser", Category::Files, Severity::Medium, "Could handle files in the ChromeOS file browser.", "Files"),
    p("fileSystemProvider", "File system provider", Category::Files, Severity::Medium, "Could provide file systems on ChromeOS.", "Files"),
    p("find", "Find in page", Category::Tabs, Severity::Medium, "Could search text in open tabs.", "Page text"),
    p("fontSettings", "Font settings", Category::BrowserControl, Severity::Low, "Could change font settings.", "Browser settings"),
    p("gcm", "Push messages", Category::Network, Severity::Low, "Could receive push messages.", "Push messages"),
    p("geolocation", "Location", Category::Device, Severity::High, "Could read your location.", "Location"),
    p("history", "Browsing history", Category::BrowsingData, Severity::High, "Could read and change browsing history.", "Browsing history"),
    p("identity", "Sign-in tokens", Category::Identity, Severity::Medium, "Could request account sign-in tokens.", "Account tokens"),
    p("identity.email", "Account email", Category::Identity, Severity::Medium, "Could read your account email address.", "Account email"),
    p("idle", "Idle state", Category::System, Severity::Low, "Could see when you are away.", "Idle state"),
    p("management", "Manage extensions", Category::BrowserControl, Severity::High, "Could list, disable or remove other extensions.", "Other extensions"),
    p("menus", "Menu items", Category::Interface, Severity::Info, "Could add menu items.", "Context menu"),
    p("nativeMessaging", "Talk to local programs", Category::System, Severity::High, "Could exchange messages with an installed program outside the browser.", "Local programs"),
    p("notifications", "Notifications", Category::Interface, Severity::Info, "Could show notifications.", "Notifications"),
    p("offscreen", "Hidden page", Category::System, Severity::Low, "Could run a hidden page of its own.", "Extension process"),
    p("pageCapture", "Save pages", Category::Tabs, Severity::High, "Could save the full content of pages.", "Page content"),
    p("pkcs11", "Security modules", Category::Identity, Severity::High, "Could load security modules.", "Certificates"),
    p("platformKeys", "Client certificates", Category::Identity, Severity::High, "Could use client certificates.", "Certificates"),
    p("power", "Keep awake", Category::System, Severity::Info, "Could stop the device from sleeping.", "Power state"),
    p("printerProvider", "Printing", Category::Device, Severity::Low, "Could provide printers.", "Printing"),
    p("printing", "Printing", Category::Device, Severity::Low, "Could send print jobs.", "Printing"),
    p("privacy", "Privacy settings", Category::BrowserControl, Severity::High, "Could change privacy and security settings.", "Privacy settings"),
    p("processes", "Browser processes", Category::System, Severity::Medium, "Could inspect browser processes.", "Browser process"),
    p("proxy", "Proxy", Category::Network, Severity::High, "Could route traffic through another server.", "All network traffic"),
    p("readingList", "Reading list", Category::BrowsingData, Severity::Medium, "Could read and change the reading list.", "Reading list"),
    p("scripting", "Run scripts in pages", Category::Tabs, Severity::High, "Could run code in pages on sites it can access.", "Page content"),
    p("search", "Search", Category::Interface, Severity::Info, "Could start searches with your search engine.", "Search"),
    p("sessions", "Closed tabs and devices", Category::BrowsingData, Severity::Medium, "Could read recently closed tabs and other signed-in devices.", "Browsing sessions"),
    p("sidePanel", "Side panel", Category::Interface, Severity::Info, "Could show a side panel.", "Side panel"),
    p("storage", "Own storage", Category::Storage, Severity::Info, "Could store its own data.", "Extension storage"),
    p("system.cpu", "Processor details", Category::Device, Severity::Low, "Could read processor details.", "Device details"),
    p("system.display", "Display details", Category::Device, Severity::Low, "Could read display details.", "Device details"),
    p("system.memory", "Memory details", Category::Device, Severity::Low, "Could read memory details.", "Device details"),
    p("system.storage", "Storage devices", Category::Device, Severity::Medium, "Could list and eject storage devices.", "Storage devices"),
    p("tabCapture", "Tab capture", Category::Device, Severity::High, "Could record the picture and sound of a tab.", "Tab audio and video"),
    p("tabGroups", "Tab groups", Category::Tabs, Severity::Low, "Could read and change tab groups.", "Tab groups"),
    p("tabHide", "Hide tabs", Category::Tabs, Severity::Low, "Could hide tabs.", "Tabs"),
    p("tabs", "Tab addresses and titles", Category::BrowsingData, Severity::Medium, "Could read the address and title of every open tab.", "Open tab addresses"),
    p("theme", "Theme", Category::Interface, Severity::Info, "Could change the browser theme.", "Browser theme"),
    p("topSites", "Most visited sites", Category::BrowsingData, Severity::Medium, "Could read your most visited sites.", "Most visited sites"),
    p("tts", "Speech output", Category::Interface, Severity::Info, "Could speak text.", "Speech"),
    p("ttsEngine", "Speech engine", Category::Interface, Severity::Medium, "Could receive all text spoken by the browser.", "Speech"),
    p("unlimitedStorage", "Unlimited storage", Category::Storage, Severity::Info, "Could store large amounts of its own data.", "Extension storage"),
    p("userScripts", "User scripts", Category::Tabs, Severity::High, "Could run user-supplied scripts in pages.", "Page content"),
    p("videoCapture", "Camera capture", Category::Device, Severity::High, "Could record video.", "Camera"),
    p("vpnProvider", "VPN", Category::Network, Severity::High, "Could route traffic as a VPN.", "All network traffic"),
    p("wallpaper", "Wallpaper", Category::Interface, Severity::Info, "Could change the wallpaper.", "Wallpaper"),
    p("webAuthenticationProxy", "Passkey requests", Category::Identity, Severity::High, "Could handle passkey requests from sites.", "Passkeys"),
    p("webNavigation", "Page navigation", Category::BrowsingData, Severity::Medium, "Could see each page navigation.", "Browsing activity"),
    p("webRequest", "Observe requests", Category::Network, Severity::High, "Could observe network requests on sites it can access.", "Network requests"),
    p("webRequestAuthProvider", "Answer sign-in prompts", Category::Network, Severity::High, "Could answer network sign-in prompts.", "Network sign-in"),
    p("webRequestBlocking", "Change requests", Category::Network, Severity::High, "Could block or change network requests on sites it can access.", "Network requests"),
    p("webRequestFilterResponse", "Change responses", Category::Network, Severity::High, "Could read and change responses on sites it can access.", "Network responses"),
];

/// Looks up a permission. `None` means the catalogue does not know it, which is
/// uncertainty and not a sign of safety or danger.
#[must_use]
pub fn lookup(name: &str) -> Option<&'static PermissionInfo> {
    CATALOGUE.binary_search_by(|p| p.name.cmp(name)).ok().and_then(|i| CATALOGUE.get(i))
}

/// Permissions that act on page content or traffic and matter most with wide host access.
pub const PAGE_POWER: [&str; 11] = [
    "cookies",
    "declarativeNetRequest",
    "declarativeNetRequestWithHostAccess",
    "pageCapture",
    "scripting",
    "userScripts",
    "webRequest",
    "webRequestAuthProvider",
    "webRequestBlocking",
    "webRequestFilterResponse",
    "debugger",
];
