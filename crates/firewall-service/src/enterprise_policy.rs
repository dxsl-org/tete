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

/// Built-in Microsoft `AllowMicrosoft.xml` baseline (Windows 10/11 official Code Integrity schema)
/// so WDAC Base Policies always allow Microsoft/WHQL kernel drivers, Windows OS binaries, Store apps,
/// and `%WINDIR%` / `%OSDRIVE%\Program Files*` even if the host lacks `ExamplePolicies\AllowMicrosoft.xml`.
const ALLOW_MICROSOFT_BASELINE_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <VersionEx>10.0.3.0</VersionEx>
  <PolicyID>{959A0F15-8985-4551-A208-5FFE9EDB3A70}</PolicyID>
  <BasePolicyID>{959A0F15-8985-4551-A208-5FFE9EDB3A70}</BasePolicyID>
  <PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>
  <Rules>
    <Rule>
      <Option>Enabled:Unsigned System Integrity Policy</Option>
    </Rule>
    <Rule>
      <Option>Enabled:Advanced Boot Options Menu</Option>
    </Rule>
    <Rule>
      <Option>Enabled:UMCI</Option>
    </Rule>
    <Rule>
      <Option>Enabled:Inherit Default Policy</Option>
    </Rule>
    <Rule>
      <Option>Enabled:Dynamic Code Security</Option>
    </Rule>
    <Rule>
      <Option>Enabled:Update Policy No Reboot</Option>
    </Rule>
    <Rule>
      <Option>Enabled:Allow Supplemental Policies</Option>
    </Rule>
  </Rules>
  <EKUs>
    <EKU ID="ID_EKU_STORE" FriendlyName="Windows Store EKU" Value="010a2b0601040182374c0301" />
  </EKUs>
  <FileRules>
    <FileAttrib ID="ID_FILEATTRIB_REFRESH_POLICY" FriendlyName="RefreshPolicy.exe FileAttribute" FileName="RefreshPolicy.exe" MinimumFileVersion="10.0.19042.0" />
  </FileRules>
  <Signers>
    <Signer ID="ID_SIGNER_MICROSOFT_PRODUCT_1997" Name="MincryptKnownRootMicrosoftProductRoot1997">
      <CertRoot Type="Wellknown" Value="04" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_PRODUCT_2001" Name="MincryptKnownRootMicrosoftProductRoot2001">
      <CertRoot Type="Wellknown" Value="05" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_PRODUCT_2010" Name="MincryptKnownRootMicrosoftProductRoot2010">
      <CertRoot Type="Wellknown" Value="06" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_STANDARD_2011" Name="MincryptKnownRootMicrosoftStandardRoot2011">
      <CertRoot Type="Wellknown" Value="07" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_CODEVERIFICATION_2006" Name="MincryptKnownRootMicrosoftCodeVerificationRoot2006">
      <CertRoot Type="Wellknown" Value="08" />
    </Signer>
    <Signer ID="ID_SIGNER_TEST2010" Name="MincryptKnownRootMicrosoftTestRoot2010">
      <CertRoot Type="Wellknown" Value="0A" />
    </Signer>
    <Signer ID="ID_SIGNER_DRM" Name="MincryptKnownRootMicrosoftDMDRoot2005">
      <CertRoot Type="Wellknown" Value="0C" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_FLIGHT_2014" Name="MincryptKnownRootMicrosoftFlightRoot2014">
      <CertRoot Type="Wellknown" Value="0E" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_PRODUCT_1997_UMCI" Name="MincryptKnownRootMicrosoftProductRoot1997">
      <CertRoot Type="Wellknown" Value="04" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_PRODUCT_2001_UMCI" Name="MincryptKnownRootMicrosoftProductRoot2001">
      <CertRoot Type="Wellknown" Value="05" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_PRODUCT_2010_UMCI" Name="MincryptKnownRootMicrosoftProductRoot2010">
      <CertRoot Type="Wellknown" Value="06" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_STANDARD_2011_UMCI" Name="MincryptKnownRootMicrosoftStandardRoot2011">
      <CertRoot Type="Wellknown" Value="07" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_CODEVERIFICATION_2006_UMCI" Name="MincryptKnownRootMicrosoftCodeVerificationRoot2006">
      <CertRoot Type="Wellknown" Value="08" />
    </Signer>
    <Signer ID="ID_SIGNER_TEST2010_UMCI" Name="MincryptKnownRootMicrosoftTestRoot2010">
      <CertRoot Type="Wellknown" Value="0A" />
    </Signer>
    <Signer ID="ID_SIGNER_DRM_UMCI" Name="MincryptKnownRootMicrosoftDMDRoot2005">
      <CertRoot Type="Wellknown" Value="0C" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_FLIGHT_2014_UMCI" Name="MincryptKnownRootMicrosoftFlightRoot2014">
      <CertRoot Type="Wellknown" Value="0E" />
    </Signer>
    <Signer ID="ID_SIGNER_STORE" Name="Microsoft MarketPlace PCA 2011">
      <CertRoot Type="TBS" Value="FC9EDE3DCCA09186B2D3BF9B738A2050CB1A554DA2DCADB55F3F72EE17721378" />
      <CertEKU ID="ID_EKU_STORE" />
    </Signer>
    <Signer ID="ID_SIGNER_MICROSOFT_REFRESH_POLICY" Name="Microsoft Code Signing PCA 2011">
      <CertRoot Type="TBS" Value="F6F717A43AD9ABDDC8CEFDDE1C505462535E7D1307E630F9544A2D14FE8BF26E" />
      <CertPublisher Value="Microsoft Corporation" />
      <FileAttribRef RuleID="ID_FILEATTRIB_REFRESH_POLICY" />
    </Signer>
  </Signers>
  <SigningScenarios>
    <SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_KMCI" FriendlyName="Kernel Mode Signing Scenario">
      <ProductSigners>
        <AllowedSigners>
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_PRODUCT_1997" />
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_PRODUCT_2001" />
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_PRODUCT_2010" />
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_STANDARD_2011" />
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_CODEVERIFICATION_2006" />
          <AllowedSigner SignerId="ID_SIGNER_DRM" />
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_FLIGHT_2014" />
          <AllowedSigner SignerId="ID_SIGNER_TEST2010" />
        </AllowedSigners>
      </ProductSigners>
    </SigningScenario>
    <SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_UMCI" FriendlyName="User Mode Signing Scenario">
      <ProductSigners>
        <AllowedSigners>
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_PRODUCT_1997_UMCI" />
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_PRODUCT_2001_UMCI" />
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_PRODUCT_2010_UMCI" />
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_STANDARD_2011_UMCI" />
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_CODEVERIFICATION_2006_UMCI" />
          <AllowedSigner SignerId="ID_SIGNER_DRM_UMCI" />
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_FLIGHT_2014_UMCI" />
          <AllowedSigner SignerId="ID_SIGNER_STORE" />
          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_REFRESH_POLICY" />
          <AllowedSigner SignerId="ID_SIGNER_TEST2010_UMCI" />
        </AllowedSigners>
      </ProductSigners>
    </SigningScenario>
  </SigningScenarios>
  <UpdatePolicySigners />
  <CiSigners>
    <CiSigner SignerId="ID_SIGNER_STORE" />
  </CiSigners>
  <HvciOptions>0</HvciOptions>
</SiPolicy>
"#;

fn replace_xml_tag_body(xml: &str, tag: &str, new_body: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    if let Some(start) = xml.find(&open) {
        let body_start = start + open.len();
        if let Some(rel_end) = xml[body_start..].find(&close) {
            let mut out = String::with_capacity(xml.len() + new_body.len());
            out.push_str(&xml[..body_start]);
            out.push_str(new_body);
            out.push_str(&xml[body_start + rel_end..]);
            return out;
        }
    }
    xml.to_string()
}

fn strip_audit_mode_rule(xml: &str) -> String {
    let mut out = xml.to_string();
    for pattern in [
        "    <Rule>\r\n      <Option>Enabled:Audit Mode</Option>\r\n    </Rule>\r\n",
        "    <Rule>\n      <Option>Enabled:Audit Mode</Option>\n    </Rule>\n",
        "<Rule><Option>Enabled:Audit Mode</Option></Rule>",
    ] {
        out = out.replace(pattern, "");
    }
    out
}

/// Validate that a compiled WDAC XML policy has populated signers and allowed signers
/// so an empty default-deny `Enabled:UMCI` policy can never brick user-mode execution or boot.
pub fn validate_wdac_xml_has_signers(xml: &str) -> Result<(), String> {
    if !xml.contains("<Signer ") || !xml.contains("<AllowedSigner ") {
        return Err(
            "Security refusal: WDAC policy has empty <Signers>/<AllowedSigners> and would block OS boot."
                .into(),
        );
    }
    Ok(())
}

/// Generate a boot-safe Microsoft Code Integrity (`SiPolicy`) WDAC XML policy derived from
/// Windows' official `AllowMicrosoft.xml` baseline (all Microsoft/WHQL kernel + user-mode signers)
/// plus `%WINDIR%\*`, `%OSDRIVE%\Program Files\*`, and `%OSDRIVE%\Program Files (x86)\*` allow rules.
pub fn render_wdac_policy_xml(mode: EnterprisePolicyMode) -> String {
    let host_template =
        Path::new(r"C:\Windows\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml");
    let base = std::fs::read_to_string(host_template)
        .ok()
        .filter(|s| {
            s.contains("<Signer ")
                && s.contains("<AllowedSigner ")
                && s.contains("</ProductSigners>")
        })
        .unwrap_or_else(|| ALLOW_MICROSOFT_BASELINE_XML.to_string());

    let mut xml = replace_xml_tag_body(&base, "PolicyID", TETE_WDAC_POLICY_GUID);
    xml = replace_xml_tag_body(&xml, "BasePolicyID", TETE_WDAC_POLICY_GUID);
    xml = strip_audit_mode_rule(&xml);

    // Ensure recovery, UMCI, and runtime filepath options are present.
    let mut extra_rules = String::new();
    for opt in [
        "Enabled:Unsigned System Integrity Policy",
        "Enabled:Advanced Boot Options Menu",
        "Enabled:UMCI",
        "Enabled:Update Policy No Reboot",
        "Enabled:Allow Supplemental Policies",
        "Disabled:Runtime FilePath Rule Protection",
    ] {
        if !xml.contains(opt) {
            extra_rules.push_str(&format!(
                "    <Rule>\n      <Option>{opt}</Option>\n    </Rule>\n"
            ));
        }
    }
    if mode == EnterprisePolicyMode::Audit {
        extra_rules
            .push_str("    <Rule>\n      <Option>Enabled:Audit Mode</Option>\n    </Rule>\n");
    }
    if !extra_rules.is_empty() {
        xml = xml.replacen("</Rules>", &format!("{extra_rules}  </Rules>"), 1);
    }

    // Add Program Files & Windows path allow rules so Tete and installed apps run under UMCI Enforce.
    let allow_file_rules = "    <Allow ID=\"ID_ALLOW_TETE_WINDIR\" FriendlyName=\"Allow Windows\" FilePath=\"%WINDIR%\\*\" />\n    <Allow ID=\"ID_ALLOW_TETE_PF64\" FriendlyName=\"Allow Program Files\" FilePath=\"%OSDRIVE%\\Program Files\\*\" />\n    <Allow ID=\"ID_ALLOW_TETE_PF86\" FriendlyName=\"Allow Program Files x86\" FilePath=\"%OSDRIVE%\\Program Files (x86)\\*\" />\n";
    if xml.contains("</FileRules>") {
        xml = xml.replacen(
            "</FileRules>",
            &format!("{allow_file_rules}  </FileRules>"),
            1,
        );
    } else if xml.contains("<FileRules />") {
        xml = xml.replacen(
            "<FileRules />",
            &format!("<FileRules>\n{allow_file_rules}  </FileRules>"),
            1,
        );
    }

    // Reference the Allow FileRules inside `<ProductSigners>` of User Mode SigningScenario (`Value="12"`).
    let file_rules_ref = "\n        <FileRulesRef>\n          <FileRuleRef RuleID=\"ID_ALLOW_TETE_WINDIR\" />\n          <FileRuleRef RuleID=\"ID_ALLOW_TETE_PF64\" />\n          <FileRuleRef RuleID=\"ID_ALLOW_TETE_PF86\" />\n        </FileRulesRef>\n      </ProductSigners>";
    if let Some(umci_pos) = xml.find("Value=\"12\"") {
        if let Some(rel_close) = xml[umci_pos..].find("</ProductSigners>") {
            let insert_at = umci_pos + rel_close;
            let mut patched = String::with_capacity(xml.len() + file_rules_ref.len());
            patched.push_str(&xml[..insert_at]);
            patched.push_str(file_rules_ref);
            patched.push_str(&xml[insert_at + "</ProductSigners>".len()..]);
            xml = patched;
        }
    }
    xml
}

fn run_ps(script: &str) -> Result<String, String> {
    let ps_exe = crate::managed::system32_exe(r"WindowsPowerShell\v1.0\powershell.exe")?;
    let out = Command::new(ps_exe)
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

/// Select the AppLocker XML to restore when disabling Tete's policy:
/// preserves any pre-existing enterprise backup if present; otherwise applies `NotConfigured`.
pub fn select_applocker_restore_xml(backup_xml: Option<&str>) -> String {
    if let Some(existing) = backup_xml.map(str::trim).filter(|s| !s.is_empty()) {
        existing.to_string()
    } else {
        render_applocker_policy_xml(EnterprisePolicyMode::Off, &[])
    }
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
    let policy_file = data_dir.join(APPLOCKER_POLICY_FILE);

    if mode == EnterprisePolicyMode::Off {
        let existing_backup = std::fs::read_to_string(&backup_file).ok();
        let had_backup = existing_backup
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let restore_xml = select_applocker_restore_xml(existing_backup.as_deref());
        std::fs::write(&policy_file, &restore_xml)
            .map_err(|e| format!("write AppLocker restore XML: {e}"))?;
        let cmd = format!(
            "Set-AppLockerPolicy -XmlPolicy '{}'",
            ps_quote(&policy_file)
        );
        run_ps(&cmd)?;
        if had_backup {
            let _ = std::fs::remove_file(&backup_file);
        }
        let mut st = load_state(data_dir);
        st.applocker_mode = EnterprisePolicyMode::Off;
        save_state(data_dir, &st)?;
        let status = crate::hardening::current_status(data_dir);
        return Ok((
            status,
            if had_backup {
                "Restored pre-existing AppLocker policy from backup.".into()
            } else {
                "AppLocker policy set to off (NotConfigured).".into()
            },
        ));
    }

    if !backup_file.exists() {
        if let Ok(existing_xml) = run_ps("Get-AppLockerPolicy -Local -Xml") {
            if !existing_xml.is_empty() {
                let _ = std::fs::write(&backup_file, existing_xml);
            }
        }
    }

    let xml = render_applocker_policy_xml(mode, &[]);
    std::fs::write(&policy_file, &xml).map_err(|e| format!("write AppLocker XML: {e}"))?;

    if let Ok(sc_exe) = crate::managed::system32_exe("sc.exe") {
        let _ = Command::new(&sc_exe)
            .args(["config", "AppIDSvc", "start=", "auto"])
            .output();
        let _ = Command::new(&sc_exe).args(["start", "AppIDSvc"]).output();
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
        if let Ok(citool) = crate::managed::system32_exe("CiTool.exe") {
            let _ = Command::new(citool)
                .args(["--remove-policy", TETE_WDAC_POLICY_GUID, "-json"])
                .output();
        }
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
    validate_wdac_xml_has_signers(&xml)?;
    let xml_file = data_dir.join(WDAC_POLICY_XML_FILE);
    let cip_file = data_dir.join(WDAC_POLICY_CIP_FILE);
    std::fs::write(&xml_file, &xml).map_err(|e| format!("write WDAC XML: {e}"))?;

    let convert_cmd = format!(
        "ConvertFrom-CIPolicy -XmlFilePath '{}' -BinaryFilePath '{}'",
        ps_quote(&xml_file),
        ps_quote(&cip_file)
    );
    run_ps(&convert_cmd)?;

    let citool_ok = crate::managed::system32_exe("CiTool.exe")
        .ok()
        .and_then(|citool| {
            Command::new(citool)
                .args(["--update-policy", &cip_file.to_string_lossy(), "-json"])
                .output()
                .ok()
        })
        .is_some_and(|o| o.status.success());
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
        assert_eq!(
            select_applocker_restore_xml(Some("<AppLockerPolicy Version=\"1\" />")),
            "<AppLockerPolicy Version=\"1\" />"
        );
        assert!(select_applocker_restore_xml(None).contains("EnforcementMode=\"NotConfigured\""));
    }

    #[test]
    fn wdac_xml_toggles_audit_mode_and_keeps_recovery_safety_options() {
        let audit = render_wdac_policy_xml(EnterprisePolicyMode::Audit);
        assert!(audit.contains(TETE_WDAC_POLICY_GUID));
        assert!(audit.contains("Enabled:Audit Mode"));
        assert!(audit.contains("Enabled:Unsigned System Integrity Policy"));
        assert!(audit.contains("Enabled:Advanced Boot Options Menu"));
        assert!(audit.contains("Enabled:UMCI"));
        assert!(audit.contains("Disabled:Runtime FilePath Rule Protection"));
        assert!(audit.contains("ID_ALLOW_TETE_PF64"));
        assert!(validate_wdac_xml_has_signers(&audit).is_ok());

        let enforce = render_wdac_policy_xml(EnterprisePolicyMode::Enforce);
        assert!(!enforce.contains("Enabled:Audit Mode"));
        assert!(enforce.contains("Enabled:Unsigned System Integrity Policy"));
        assert!(enforce.contains("Enabled:Advanced Boot Options Menu"));
        assert!(validate_wdac_xml_has_signers(&enforce).is_ok());
        assert!(validate_wdac_xml_has_signers("<SiPolicy><Signers /></SiPolicy>").is_err());

        // Verify live `ConvertFrom-CIPolicy` compiles the generated Enforce XML cleanly.
        let base = std::env::temp_dir().join(format!("tete_wdac_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&base);
        let xml_path = base.join("policy.xml");
        let cip_path = base.join("policy.cip");
        std::fs::write(&xml_path, &enforce).expect("write temp wdac xml");
        let cmd = format!(
            "ConvertFrom-CIPolicy -XmlFilePath '{}' -BinaryFilePath '{}'",
            ps_quote(&xml_path),
            ps_quote(&cip_path)
        );
        let res = run_ps(&cmd);
        let cip_len = std::fs::metadata(&cip_path).map(|m| m.len()).unwrap_or(0);
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            res.is_ok() && cip_len > 0,
            "ConvertFrom-CIPolicy must compile generated WDAC Enforce XML: {res:?} (len={cip_len})"
        );
    }
}
