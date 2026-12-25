#[derive(Debug, Clone, Default)]
pub struct EntryOptions {
    pub compress_level: Option<i32>,
    pub encrypt: bool,
    pub custom_key: Option<[u8; 32]>,
    pub hash: bool,
    pub capacity: Option<u64>,
    pub append_only: bool,
    pub stream: bool,
}

impl EntryOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn compress(mut self, level: i32) -> Self {
        self.compress_level = Some(level);
        self
    }

    pub fn encrypt(mut self) -> Self {
        self.encrypt = true;
        self
    }

    pub fn encrypt_with(mut self, key: [u8; 32]) -> Self {
        self.encrypt = true;
        self.custom_key = Some(key);
        self
    }

    pub fn hash(mut self) -> Self {
        self.hash = true;
        self
    }

    pub fn capacity(mut self, cap: u64) -> Self {
        self.capacity = Some(cap);
        self
    }

    pub fn append_only(mut self) -> Self {
        self.append_only = true;
        self
    }

    pub fn stream(mut self) -> Self {
        self.stream = true;
        self
    }
}
