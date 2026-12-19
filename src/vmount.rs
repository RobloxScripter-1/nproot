use std::collections::HashMap;
use std::path::PathBuf;

pub struct MountTable {
    entries: HashMap<PathBuf, PathBuf>,
    pub root: PathBuf,
}

impl MountTable {
    pub fn new(root: PathBuf) -> Self {
        MountTable {
            entries: HashMap::new(),
            root,
        }
    }

    #[allow(dead_code)]
    pub fn bind(&mut self, guest_mp: PathBuf, host_src: PathBuf) {
        self.entries.insert(guest_mp, host_src);
    }

    #[allow(dead_code)]
    pub fn unbind(&mut self, guest_mp: &PathBuf) -> bool {
        self.entries.remove(guest_mp).is_some()
    }

    #[allow(dead_code)]
    pub fn resolve(&self, guest: &str) -> PathBuf {
        let g = PathBuf::from(guest.trim_start_matches('/'));
        for (mp, host) in &self.entries {
            if g.starts_with(mp) {
                if let Ok(suffix) = g.strip_prefix(mp) {
                    return host.join(suffix);
                }
            }
        }
        self.root.join(g)
    }
}