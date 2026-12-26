#[doc = include_str!("../docs/options.md")]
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
    /// Creates default options with no compression, encryption, hashing, or reserved capacity.
    ///
    /// # Example
    /// ```
    /// use binforge::EntryOptions;
    ///
    /// let opts = EntryOptions::new();
    /// assert!(opts.compress_level.is_none());
    /// assert!(!opts.encrypt);
    /// assert!(!opts.hash);
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Enables Zstd compression for the entry at the specified level (`1..=22`).
    ///
    /// Compression is only stored if the compressed output is smaller than the original data.
    ///
    /// # Example
    /// ```
    /// use binforge::EntryOptions;
    ///
    /// let opts = EntryOptions::new().compress(3);
    /// ```
    pub fn compress(mut self, level: i32) -> Self {
        self.compress_level = Some(level);
        self
    }

    /// Enables AES-256-GCM encryption using the archive's default `cipher_key`.
    ///
    /// # Example
    /// ```
    /// use binforge::EntryOptions;
    ///
    /// let opts = EntryOptions::new().encrypt();
    /// ```
    pub fn encrypt(mut self) -> Self {
        self.encrypt = true;
        self
    }

    /// Enables AES-256-GCM encryption using a per-entry 32-byte key.
    ///
    /// Pass the same key to [`Reader::get_with_key`](crate::Reader::get_with_key) when reading.
    ///
    /// # Example
    /// ```
    /// use binforge::EntryOptions;
    ///
    /// let personal_key = [42u8; 32];
    /// let opts = EntryOptions::new().encrypt_with(personal_key);
    /// ```
    pub fn encrypt_with(mut self, key: [u8; 32]) -> Self {
        self.encrypt = true;
        self.custom_key = Some(key);
        self
    }

    /// Computes and stores a SHA-256 hash of the uncompressed, unencrypted payload.
    ///
    /// Verify it later with [`Reader::verify`](crate::Reader::verify).
    ///
    /// # Example
    /// ```
    /// use binforge::EntryOptions;
    ///
    /// let opts = EntryOptions::new().hash();
    /// ```
    pub fn hash(mut self) -> Self {
        self.hash = true;
        self
    }

    /// Pre-allocates a fixed slot size (in bytes) for in-place updates.
    ///
    /// Subsequent writes fit into the same slot without rewriting the archive as long as
    /// the new encoded size does not exceed `cap`.
    ///
    /// # Example
    /// ```
    /// use binforge::EntryOptions;
    ///
    /// let opts = EntryOptions::new().capacity(256);
    /// ```
    pub fn capacity(mut self, cap: u64) -> Self {
        self.capacity = Some(cap);
        self
    }

    /// Marks the entry with the `APPEND_ONLY` flag.
    pub fn append_only(mut self) -> Self {
        self.append_only = true;
        self
    }

    /// Marks the entry with the `STREAM` flag for chunked reading.
    pub fn stream(mut self) -> Self {
        self.stream = true;
        self
    }
}
