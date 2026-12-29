#[cfg(windows)]
#[path = "windows_tray.rs"]
pub mod tray;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

#[cfg(not(windows))]
mod stub;
#[cfg(not(windows))]
pub use stub::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;

    #[test]
    fn detect_os_lang_returns_supported_lang() {
        let lang = detect_os_lang();
        assert!(matches!(lang, Lang::En | Lang::Vi));
    }

    #[cfg(windows)]
    #[test]
    fn is_installed_binary_distinguishes_program_files() {
        assert!(is_installed_binary(std::path::Path::new(
            r"C:\Program Files\Tete\tete.exe"
        )));
        assert!(!is_installed_binary(std::path::Path::new(
            r"D:\Tete\tete.exe"
        )));
    }
}
