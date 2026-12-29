//! Enterprise Windows Application Control Orchestrator: AppLocker XML (`Exe`/`Dll`/`Script`/`Msi`)
//! and WDAC (`SiPolicy` XML → `.cip` via `ConvertFrom-CIPolicy` + `CiTool.exe`).

use std::path::{Path, PathBuf};
use std::process::Command;

use firewall_ipc::{EnterprisePolicyMode, HardeningStatus};
use serde::{Deserialize, Serialize};

/// Deterministic GUID owned by Tete Security for its supplemental/base WDAC policy.
pub const TETE_WDAC_POLICY_GUID: &str = "{8F4E2A10-5B7C-4D9E-9A11-2C3D4E5F6079}";
const STATE_FILE_NAME: &str = "enterprise_policy_state.json";
const APPLOCKER_BACKUP_FILE: &str = "applocker_backup.xml";
const APPLOCKER_POLICY_FILE: &str = "tete_applocker_policy.xml";
const WDAC_POLICY_XML_FILE: &str = "tete_wdac_policy.xml";
const WDAC_POLICY_CIP_FILE: &str = "tete_wdac_policy.cip";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnterprisePolicyState {
    pub applocker_mode: EnterprisePolicyMode,
    pub wdac_mode: EnterprisePolicyMode,
    pub wdac_reboot_required: bool,
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_FILE_NAME)
}

pub fn load_state(data_dir: &Path) -> EnterprisePolicyState {
    std::fs::read_to_string(state_path(data_dir))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_state(data_dir: &Path, state: &EnterprisePolicyState) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| format!("create data dir: {e}"))?;
    let path = state_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(state).map_err(|e| format!("serialize state: {e}"))?;
    std::fs::write(&tmp, &json).map_err(|e| format!("write state tmp: {e}"))?;
    if std::fs::rename(&tmp, &path).is_err() {
        std::fs::write(&path, &json).map_err(|e| format!("write state: {e}"))?;
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(())
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn applocker_enforcement_attr(mode: EnterprisePolicyMode) -> &'static str {
    match mode {
        EnterprisePolicyMode::Off => "NotConfigured",
        EnterprisePolicyMode::Audit => "AuditOnly",
        EnterprisePolicyMode::Enforce => "Enabled",
    }
}

/// Generate a safe baseline AppLocker XML policy covering `Exe`, `Dll`, `Script`, and `Msi`.
/// Always preserves `BUILTIN\Administrators`, `%WINDIR%\*`, `%PROGRAMFILES%\*`, and
/// `%OSDRIVE%\Program Files (x86)\*`, plus any XML-escaped `extra_allow_paths`.
pub fn render_applocker_policy_xml(
    mode: EnterprisePolicyMode,
    extra_allow_paths: &[String],
) -> String {
    let enforcement = applocker_enforcement_attr(mode);
    let mut extras = String::new();
    for (idx, p) in extra_allow_paths.iter().enumerate() {
        let escaped = xml_escape(p.trim());
        if escaped.is_empty() {
            continue;
        }
        extras.push_str(&format!(
            "    <FilePathRule Id=\"e0000000-0000-4000-8000-{idx:012x}\" Name=\"Tete Custom Allow {idx}\" Description=\"Admin-approved path\" UserOrGroupSid=\"S-1-1-0\" Action=\"Allow\">\n\
               <Conditions>\n\
                 <FilePathCondition Path=\"{escaped}\" />\n\
               </Conditions>\n\
             </FilePathRule>\n"
        ));
    }

    let mut xml = String::from("<AppLockerPolicy Version=\"1\">\n");
    for (rule_type, prefix) in [("Exe", "a"), ("Dll", "b"), ("Script", "c"), ("Msi", "d")] {
        xml.push_str(&format!(
            "  <RuleCollection Type=\"{rule_type}\" EnforcementMode=\"{enforcement}\">\n\
               <FilePathRule Id=\"{prefix}0000000-0000-4000-8000-000000000001\" Name=\"Tete Allow Windows\" Description=\"System binaries\" UserOrGroupSid=\"S-1-1-0\" Action=\"Allow\">\n\
                 <Conditions><FilePathCondition Path=\"%WINDIR%\\*\" /></Conditions>\n\
               </FilePathRule>\n\
               <FilePathRule Id=\"{prefix}0000000-0000-4000-8000-000000000002\" Name=\"Tete Allow Program Files\" Description=\"Installed applications\" UserOrGroupSid=\"S-1-1-0\" Action=\"Allow\">\n\
                 <Conditions><FilePathCondition Path=\"%PROGRAMFILES%\\*\" /></Conditions>\n\
               </FilePathRule>\n\
               <FilePathRule Id=\"{prefix}0000000-0000-4000-8000-000000000003\" Name=\"Tete Allow Program Files (x86)\" Description=\"32-bit applications\" UserOrGroupSid=\"S-1-1-0\" Action=\"Allow\">\n\
                 <Conditions><FilePathCondition Path=\"%OSDRIVE%\\Program Files (x86)\\*\" /></Conditions>\n\
               </FilePathRule>\n\
               <FilePathRule Id=\"{prefix}0000000-0000-4000-8000-000000000004\" Name=\"Tete Allow Administrators\" Description=\"Admin recovery access\" UserOrGroupSid=\"S-1-5-32-544\" Action=\"Allow\">\n\
                 <Conditions><FilePathCondition Path=\"*\" /></Conditions>\n\
               </FilePathRule>\n"
        ));
        if rule_type == "Exe" {
            xml.push_str(&extras);
        }
        xml.push_str("  </RuleCollection>\n");
    }
    xml.push_str("</AppLockerPolicy>\n");
    xml
}

/// Generate a safe Microsoft Code Integrity (`SiPolicy`) WDAC XML policy.
/// Keeps `Enabled:Unsigned System Integrity Policy` and `Enabled:Advanced Boot Options Menu`
/// enabled so the machine remains recoverable even if misconfigured.
pub fn render_wdac_policy_xml(mode: EnterprisePolicyMode) -> String {
    let audit_opt = if mode == EnterprisePolicyMode::Audit {
        "    <Rule>\n      <Option>Enabled:Audit Mode</Option>\n    </Rule>\n"
    } else {
        ""
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\" PolicyType=\"Base Policy\">\n\
  <VersionEx>1.0.0.0</VersionEx>\n\
  <PolicyID>{TETE_WDAC_POLICY_GUID}</PolicyID>\n\
  <BasePolicyID>{TETE_WDAC_POLICY_GUID}</BasePolicyID>\n\
  <Rules>\n\
    <Rule>\n      <Option>Enabled:Unsigned System Integrity Policy</Option>\n    </Rule>\n\
    <Rule>\n      <Option>Enabled:Advanced Boot Options Menu</Option>\n    </Rule>\n\
    <Rule>\n      <Option>Enabled:UMCI</Option>\n    </Rule>\n\
    <Rule>\n      <Option>Enabled:Allow Supplemental Policies</Option>\n    </Rule>\n\
{audit_opt}\
  </Rules>\n\
  <EKUs />\n\
  <FileRules />\n\
  <Signers />\n\
  <SigningScenarios>\n\
    <SigningScenario Value=\"131\" ID=\"ID_SIGNINGSCENARIO_DRIVERS_1\" FriendlyName=\"Kernel Drivers\" />\n\
    <SigningScenario Value=\"12\" ID=\"ID_SIGNINGSCENARIO_WINDOWS\" FriendlyName=\"User Mode Code Integrity\" />\n\
  </SigningScenarios>\n\
  <UpdatePolicySigners />\n\
  <CiSigners />\n\
  <HvciOptions>0</HvciOptions>\n\
</SiPolicy>\n"
    )
}

fn run_ps(script: &str) -> Result<String, String> {
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .output()
        .map_err(|e| format!("powershell launch failed: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(format!(
            "PowerShell error: {} {}",
            stderr.trim(),
            stdout.trim()
        ))
    }
}

fn ps_quote(path: &Path) -> String {
    path.to_string_lossy().replace('\'', "''")
}

pub fn apply_applocker_policy(
    data_dir: &Path,
    mode: EnterprisePolicyMode,
) -> Result<(HardeningStatus, String), String> {
    if !crate::managed::is_current_process_elevated_admin() {
        return Err("Administrator privileges required to manage AppLocker policies.".into());
    }
    let caps = crate::platform_windows::detect_windows_capabilities();
    if !caps.supports_applocker {
        return Err(
            "AppLocker requires Windows Pro, Enterprise, or Education (Windows Home detected). Use W^X Data Lock or WDAC instead."
                .into(),
        );
    }

    std::fs::create_dir_all(data_dir).map_err(|e| format!("create data dir: {e}"))?;
    let backup_file = data_dir.join(APPLOCKER_BACKUP_FILE);
    if !backup_file.exists() {
        if let Ok(existing_xml) = run_ps("Get-AppLockerPolicy -Local -Xml") {
            if !existing_xml.is_empty() {
                let _ = std::fs::write(&backup_file, existing_xml);
            }
        }
    }

    let xml = render_applocker_policy_xml(mode, &[]);
    let policy_file = data_dir.join(APPLOCKER_POLICY_FILE);
    std::fs::write(&policy_file, &xml).map_err(|e| format!("write AppLocker XML: {e}"))?;

    if mode != EnterprisePolicyMode::Off {
        let _ = Command::new("sc.exe")
            .args(["config", "AppIDSvc", "start=", "auto"])
            .output();
        let _ = Command::new("sc.exe").args(["start", "AppIDSvc"]).output();
    }

    let cmd = format!(
        "Set-AppLockerPolicy -XmlPolicy '{}'",
        ps_quote(&policy_file)
    );
    run_ps(&cmd)?;

    let mut st = load_state(data_dir);
    st.applocker_mode = mode;
    save_state(data_dir, &st)?;

    let status = crate::hardening::current_status(data_dir);
    Ok((
        status,
        format!(
            "AppLocker policy set to {} (Exe/Dll/Script/Msi).",
            mode.as_str()
        ),
    ))
}

fn active_wdac_cip_path() -> PathBuf {
    PathBuf::from(format!(
        r"C:\Windows\System32\CodeIntegrity\CiPolicies\Active\{TETE_WDAC_POLICY_GUID}.cip"
    ))
}

pub fn apply_wdac_policy(
    data_dir: &Path,
    mode: EnterprisePolicyMode,
) -> Result<(HardeningStatus, String), String> {
    if !crate::managed::is_current_process_elevated_admin() {
        return Err("Administrator privileges required to manage WDAC policies.".into());
    }

    std::fs::create_dir_all(data_dir).map_err(|e| format!("create data dir: {e}"))?;
    let mut st = load_state(data_dir);

    if mode == EnterprisePolicyMode::Off {
        let _ = Command::new("CiTool.exe")
            .args(["--remove-policy", TETE_WDAC_POLICY_GUID, "-json"])
            .output();
        let active = active_wdac_cip_path();
        if active.exists() {
            let _ = std::fs::remove_file(&active);
        }
        st.wdac_mode = EnterprisePolicyMode::Off;
        st.wdac_reboot_required = true;
        save_state(data_dir, &st)?;
        let status = crate::hardening::current_status(data_dir);
        return Ok((
            status,
            "WDAC policy removed (reboot may be required to fully unload).".into(),
        ));
    }

    let xml = render_wdac_policy_xml(mode);
    let xml_file = data_dir.join(WDAC_POLICY_XML_FILE);
    let cip_file = data_dir.join(WDAC_POLICY_CIP_FILE);
    std::fs::write(&xml_file, &xml).map_err(|e| format!("write WDAC XML: {e}"))?;

    let convert_cmd = format!(
        "ConvertFrom-CIPolicy -XmlFilePath '{}' -BinaryFilePath '{}'",
        ps_quote(&xml_file),
        ps_quote(&cip_file)
    );
    run_ps(&convert_cmd)?;

    let citool_ok = Command::new("CiTool.exe")
        .args(["--update-policy", &cip_file.to_string_lossy(), "-json"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !citool_ok {
        let dest = active_wdac_cip_path();
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create CiPolicies/Active: {e}"))?;
        }
        std::fs::copy(&cip_file, &dest).map_err(|e| format!("install WDAC .cip: {e}"))?;
    }

    st.wdac_mode = mode;
    st.wdac_reboot_required = true;
    save_state(data_dir, &st)?;
    let status = crate::hardening::current_status(data_dir);
    Ok((
        status,
        format!(
            "WDAC policy deployed in {} mode (reboot recommended for full activation).",
            mode.as_str()
        ),
    ))
}

/// Best-effort rollback of AppLocker & WDAC policies invoked during full hardening rollback.
pub fn rollback_enterprise_policies(data_dir: &Path) {
    let st = load_state(data_dir);
    if st.applocker_mode != EnterprisePolicyMode::Off {
        let _ = apply_applocker_policy(data_dir, EnterprisePolicyMode::Off);
    }
    if st.wdac_mode != EnterprisePolicyMode::Off {
        let _ = apply_wdac_policy(data_dir, EnterprisePolicyMode::Off);
    }
    let _ = std::fs::remove_file(state_path(data_dir));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applocker_xml_preserves_admin_and_windows_defaults_and_escapes_paths() {
        let extras = vec![r"D:\Tools\A&B<Test>\*".to_string()];
        let audit = render_applocker_policy_xml(EnterprisePolicyMode::Audit, &extras);
        assert!(audit.contains("EnforcementMode=\"AuditOnly\""));
        assert!(audit.contains("Type=\"Exe\""));
        assert!(audit.contains("Type=\"Dll\""));
        assert!(audit.contains("Type=\"Script\""));
        assert!(audit.contains("Type=\"Msi\""));
        assert!(audit.contains("S-1-5-32-544"));
        assert!(audit.contains("%WINDIR%\\*"));
        assert!(audit.contains("%PROGRAMFILES%\\*"));
        assert!(audit.contains("A&amp;B&lt;Test&gt;"));

        let enforce = render_applocker_policy_xml(EnterprisePolicyMode::Enforce, &[]);
        assert!(enforce.contains("EnforcementMode=\"Enabled\""));
        let off = render_applocker_policy_xml(EnterprisePolicyMode::Off, &[]);
        assert!(off.contains("EnforcementMode=\"NotConfigured\""));
    }

    #[test]
    fn wdac_xml_toggles_audit_mode_and_keeps_recovery_safety_options() {
        let audit = render_wdac_policy_xml(EnterprisePolicyMode::Audit);
        assert!(audit.contains(TETE_WDAC_POLICY_GUID));
        assert!(audit.contains("Enabled:Audit Mode"));
        assert!(audit.contains("Enabled:Unsigned System Integrity Policy"));
        assert!(audit.contains("Enabled:Advanced Boot Options Menu"));
        assert!(audit.contains("Enabled:UMCI"));

        let enforce = render_wdac_policy_xml(EnterprisePolicyMode::Enforce);
        assert!(!enforce.contains("Enabled:Audit Mode"));
        assert!(enforce.contains("Enabled:Unsigned System Integrity Policy"));
        assert!(enforce.contains("Enabled:Advanced Boot Options Menu"));
    }
}
