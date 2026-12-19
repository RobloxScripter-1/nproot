use std::path::PathBuf;

pub struct Mapper {
    pub guest_root: PathBuf,
}

impl Mapper {
    pub fn new(root: &str) -> Self {
        Mapper {
            guest_root: PathBuf::from(root),
        }
    }

    #[allow(dead_code)]
    pub fn translate(&self, guest: &str) -> PathBuf {
        if guest.starts_with('/') {
            self.guest_root.join(guest.trim_start_matches('/'))
        } else {
            PathBuf::from(guest)
        }
    }
}