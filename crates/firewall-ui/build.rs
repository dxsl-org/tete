//! Stamp `tete.exe` with its Windows version resource and multi-size shield icon.
//!
//! Code signing (SignPath) requires every signed binary to carry the same ProductName and
//! ProductVersion; keep this in sync with `crates/firewall-service/build.rs`.

#[cfg(not(windows))]
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}

#[cfg(windows)]
fn main() {
    use std::path::PathBuf;

    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let ico_path = out_dir.join("tete.ico");
    std::fs::write(&ico_path, build_shield_ico(&[16, 32, 48])).expect("write generated tete.ico");

    let version = env!("CARGO_PKG_VERSION");
    let mut res = winresource::WindowsResource::new();
    res.set_icon(ico_path.to_str().expect("utf-8 ico path"))
        .set("ProductName", "Tete Security")
        .set("FileDescription", "Tete Security")
        .set("CompanyName", "DXSL")
        .set(
            "LegalCopyright",
            "Copyright (c) 2025-2026 DXSL. MIT OR Apache-2.0",
        )
        .set("ProductVersion", version)
        .set("FileVersion", version);
    if let Err(e) = res.compile() {
        panic!("cannot embed the version resource (needs rc.exe from the Windows SDK): {e}");
    }
}

/// Deterministically synthesize a multi-size 32-bpp BGRA Windows `.ico` file matching
/// Tete's obsidian/cyan/emerald shield mark (zero external binary assets required).
#[cfg(windows)]
fn build_shield_ico(sizes: &[usize]) -> Vec<u8> {
    let images: Vec<(usize, Vec<u8>)> = sizes.iter().map(|&sz| (sz, build_ico_dib(sz))).collect();

    let count = images.len() as u16;
    let mut out = Vec::new();
    // ICONDIR header
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // type = ICO
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6u32 + (images.len() as u32) * 16;
    for (sz, dib) in &images {
        let dim = if *sz >= 256 { 0u8 } else { *sz as u8 };
        out.push(dim); // bWidth
        out.push(dim); // bHeight
        out.push(0); // bColorCount
        out.push(0); // bReserved
        out.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        out.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        out.extend_from_slice(&(dib.len() as u32).to_le_bytes()); // dwBytesInRes
        out.extend_from_slice(&offset.to_le_bytes()); // dwImageOffset
        offset += dib.len() as u32;
    }

    for (_, dib) in images {
        out.extend_from_slice(&dib);
    }
    out
}

#[cfg(windows)]
fn build_ico_dib(size: usize) -> Vec<u8> {
    let and_stride = size.div_ceil(32) * 4;
    let xor_size = size * size * 4;
    let and_size = and_stride * size;
    let mut dib = Vec::with_capacity(40 + xor_size + and_size);

    // BITMAPINFOHEADER (40 bytes)
    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&(size as i32).to_le_bytes()); // biWidth
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    dib.extend_from_slice(&((xor_size + and_size) as u32).to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    let mut and_mask = vec![0u8; and_size];
    let center = (size as f32 - 1.0) * 0.5;
    let denom = (size as f32 - 1.0).max(1.0);
    let max_half = (size as f32) * 0.39;
    let border_w = ((size as f32) / 16.0).max(1.2);

    // Bottom-up rows for DIB XOR color bitmap + AND transparency mask.
    for row_idx in 0..size {
        let y = size - 1 - row_idx;
        let fy = y as f32 / denom;
        let half_w = if fy < 0.10 {
            0.0
        } else if fy < 0.55 {
            max_half
        } else {
            max_half * (1.0 - (fy - 0.55) / 0.43).max(0.0)
        };

        for x in 0..size {
            let dx = (x as f32 - center).abs();
            let px: [u8; 4] = if dx <= half_w && (0.10..=0.96).contains(&fy) {
                let border = (half_w - dx) < border_w || fy < 0.18;
                if border {
                    // Neon Cyan (#22D3EE) in BGRA
                    [238, 211, 34, 255]
                } else {
                    // 4E inner "T" monogram in Emerald (#34D399) BGRA
                    let in_t_bar = (0.26..=0.39).contains(&fy) && dx <= (size as f32) * 0.23;
                    let in_t_stem =
                        (0.36..=0.74).contains(&fy) && dx <= ((size as f32) * 0.075).max(1.0);
                    if in_t_bar || in_t_stem {
                        [153, 211, 52, 255]
                    } else {
                        // Deep Obsidian (#0B1324) in BGRA
                        [36, 19, 11, 255]
                    }
                }
            } else {
                // Transparent pixel -> set AND mask bit to 1
                and_mask[row_idx * and_stride + (x / 8)] |= 0x80 >> (x % 8);
                [0, 0, 0, 0]
            };
            dib.extend_from_slice(&px);
        }
    }

    dib.extend_from_slice(&and_mask);
    dib
}
