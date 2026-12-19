use std::collections::HashMap;

pub struct VpidTable {
    real_to_virt: HashMap<i32, i32>,
    virt_to_real: HashMap<i32, i32>,
    next_virt: i32,
}

impl VpidTable {
    pub fn new() -> Self {
        VpidTable {
            real_to_virt: HashMap::new(),
            virt_to_real: HashMap::new(),
            next_virt: 2,
        }
    }

    pub fn enroll(&mut self, real: i32) -> i32 {
        if let Some(&v) = self.real_to_virt.get(&real) {
            return v;
        }
        let v = self.next_virt;
        self.next_virt += 1;
        self.real_to_virt.insert(real, v);
        self.virt_to_real.insert(v, real);
        v
    }

    pub fn virt_of(&self, real: i32) -> Option<i32> {
        self.real_to_virt.get(&real).copied()
    }

    pub fn real_of(&self, virt: i32) -> Option<i32> {
        self.virt_to_real.get(&virt).copied()
    }

    pub fn contains(&self, real: i32) -> bool {
        self.real_to_virt.contains_key(&real)
    }

    #[allow(dead_code)]
    pub fn remove(&mut self, real: i32) {
        if let Some(v) = self.real_to_virt.remove(&real) {
            self.virt_to_real.remove(&v);
        }
    }
}