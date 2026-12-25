//! Image mode (`--image FILE`): unpack a root filesystem tarball into a cache,
//! repair BusyBox symlinks that were flattened into text files, and give back a
//! lower layer and a per-name upper layer for `--ns`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Returns (lower root, upper layer) for an image and layer name.
pub fn prepare(image: &Path, name: &str) -> Result<(PathBuf, PathBuf), String> {
    let file = image
        .file_name()
        .ok_or("image path has no file name")?
        .to_string_lossy()
        .into_owned();
    let stem = ["tar.gz", "tgz", "tar"]
        .iter()
        .find_map(|ext| file.strip_suffix(&format!(".{}", ext)).map(str::to_string))
        .unwrap_or(file.clone());
    let home = std::env::var("HOME").map_err(|_| "HOME is not set")?;
    let base = PathBuf::from(home).join(".cache/uproot").join(&stem);
    let root = base.join("root");
    let upper = base.join("layers").join(name);
    let marker = base.join(".extracted");

    if !marker.exists() {
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&root).map_err(|e| format!("cannot create {}: {}", root.display(), e))?;
        let flags = if file.ends_with(".tar") { "-xf" } else { "-xzf" };
        let st = Command::new("tar")
            .arg(flags)
            .arg(image)
            .arg("--no-same-owner")
            .arg("-C")
            .arg(&root)
            // tar reports absolute symlinks as "saved as a file"; the repair
            // below restores them, so its warnings are noise.
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("cannot run tar: {}", e))?;
        if !st.success() {
            return Err(format!("tar failed on {}", image.display()));
        }
        repair_symlinks(&root, &root).map_err(|e| format!("symlink repair: {}", e))?;
        fs::write(&marker, file.as_bytes()).map_err(|e| format!("cannot write marker: {}", e))?;
    }

    fs::create_dir_all(&upper).map_err(|e| format!("cannot create {}: {}", upper.display(), e))?;
    Ok((root, upper))
}

/// Replace regular files that contain only an absolute path to a busybox binary
/// (what a flattened applet symlink looks like) with real symlinks.
fn repair_symlinks(root: &Path, dir: &Path) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            repair_symlinks(root, &path)?;
        } else if ft.is_file() && entry.metadata()?.len() <= 256 {
            let text = match fs::read_to_string(&path) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let target = text.trim_end_matches('\n');
            if !target.starts_with('/') || target.contains('\n') || target.contains(' ') {
                continue;
            }
            let is_busybox = Path::new(target)
                .file_name()
                .map_or(false, |n| n == "busybox");
            // Only convert when the target exists inside the root.
            let inside = root.join(target.trim_start_matches('/'));
            if is_busybox && fs::symlink_metadata(&inside).is_ok() {
                fs::remove_file(&path)?;
                std::os::unix::fs::symlink(target, &path)?;
            }
        }
    }
    Ok(())
}
