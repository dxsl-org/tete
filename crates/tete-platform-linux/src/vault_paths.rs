//! Linux sensitive credential/vault path classifier for Credential Vault Guard.

/// Classify Linux browser credential stores, crypto wallets, messaging session stores,
/// and SSH/cloud/developer secret paths.
pub fn classify_linux_sensitive_path(path: &str) -> Option<&'static str> {
    let lower = path.to_lowercase().replace('\\', "/");

    // 1. Browser Credentials / Cookies
    if (lower.contains("/.config/google-chrome/")
        || lower.contains("/.config/chromium/")
        || lower.contains("/.config/bravesoftware/")
        || lower.contains("/.config/vivaldi/")
        || lower.contains("/.config/microsoft-edge/"))
        && (lower.ends_with("/login data")
            || lower.ends_with("/login data for account")
            || lower.ends_with("/cookies")
            || lower.ends_with("/web data")
            || lower.ends_with("/local state"))
    {
        return Some("Browser Credentials/Cookies");
    }
    if lower.contains("/.mozilla/firefox/")
        && (lower.ends_with("/logins.json")
            || lower.ends_with("/key4.db")
            || lower.ends_with("/cookies.sqlite"))
    {
        return Some("Browser Credentials/Cookies");
    }

    // 2. Crypto Wallets
    if lower.contains("/.config/exodus/")
        || lower.contains("/.config/atomic/")
        || lower.contains("/.electrum/wallets/")
        || lower.contains("/.bitcoin/wallet.dat")
        || lower.contains("/.ethereum/keystore/")
    {
        return Some("Crypto Wallet");
    }

    // 3. Messaging Session / Tokens (Discord, Telegram)
    if (lower.contains("/.config/discord/")
        || lower.contains("/.config/discordcanary/")
        || lower.contains("/.config/discordptb/"))
        && lower.contains("/local storage/leveldb/")
    {
        return Some("Messaging Session/Tokens");
    }
    if lower.contains("/.local/share/telegramdesktop/tdata/") {
        return Some("Messaging Session/Tokens");
    }

    // 4. SSH / Cloud / Developer Credentials
    if lower.contains("/.ssh/")
        && (lower.ends_with("/id_rsa")
            || lower.ends_with("/id_ed25519")
            || lower.ends_with("/id_ecdsa")
            || lower.ends_with("/id_dsa")
            || lower.ends_with("/config")
            || lower.ends_with("/authorized_keys"))
    {
        return Some("SSH/Cloud Credentials");
    }
    if lower.ends_with("/.aws/credentials")
        || lower.ends_with("/.kube/config")
        || lower.ends_with("/.docker/config.json")
        || lower.ends_with("/.git-credentials")
        || lower.ends_with("/.npmrc")
        || lower.ends_with("/.pypirc")
        || lower.ends_with("/.azure/accesstokens.json")
        || lower.ends_with("/gcloud/credentials.db")
        || lower.contains("/.gnupg/private-keys-v1.d/")
    {
        return Some("SSH/Cloud Credentials");
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_linux_sensitive_vault_paths() {
        assert_eq!(
            classify_linux_sensitive_path("/home/alice/.config/google-chrome/Default/Login Data"),
            Some("Browser Credentials/Cookies")
        );
        assert_eq!(
            classify_linux_sensitive_path("/home/alice/.mozilla/firefox/abcd.default/logins.json"),
            Some("Browser Credentials/Cookies")
        );
        assert_eq!(
            classify_linux_sensitive_path("/home/alice/.electrum/wallets/default_wallet"),
            Some("Crypto Wallet")
        );
        assert_eq!(
            classify_linux_sensitive_path(
                "/home/alice/.config/discord/Local Storage/leveldb/000005.ldb"
            ),
            Some("Messaging Session/Tokens")
        );
        assert_eq!(
            classify_linux_sensitive_path(
                "/home/alice/.local/share/TelegramDesktop/tdata/D877F783D5D3EF8C"
            ),
            Some("Messaging Session/Tokens")
        );
        assert_eq!(
            classify_linux_sensitive_path("/home/alice/.ssh/id_ed25519"),
            Some("SSH/Cloud Credentials")
        );
        assert_eq!(
            classify_linux_sensitive_path("/home/alice/.aws/credentials"),
            Some("SSH/Cloud Credentials")
        );
        assert_eq!(
            classify_linux_sensitive_path("/home/alice/notes/readme.txt"),
            None
        );
    }
}
