//! SQLite connections and row access, including optional SQLCipher keying.

use super::schema::SqliteSchema;
use super::sqlcipher::{SqlCipherError, SqlCipherKey, SqlCipherProfile};
use anyhow::{Context, Result, bail};
use libsqlite3_sys as ffi;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::ptr;

pub(crate) struct SqliteConnection {
    handle: *mut ffi::sqlite3,
}

impl SqliteConnection {
    /// Open a staged evidence copy using raw-key semantics. The caller must
    /// keep its SqliteEvidence alive until the connection has been dropped.
    pub(crate) fn open_encrypted(
        path: &Path,
        key: &SqlCipherKey,
        profile: SqlCipherProfile,
    ) -> Result<Self> {
        #[cfg(not(feature = "sqlcipher"))]
        {
            let _ = (path, key, profile);
            Err(SqlCipherError::Unavailable.into())
        }
        #[cfg(feature = "sqlcipher")]
        {
            let page_size = match profile {
                SqlCipherProfile::SqlCipher3 => 1024,
                SqlCipherProfile::SqlCipher4 => 4096,
            };
            validate_wal_page_size(path, Some(page_size))?;
            // SQLite accepts a zero-byte file as a new database even without
            // CREATE. It cannot establish that a supplied key is correct.
            if fs::metadata(path)?.len() == 0 {
                return Err(SqlCipherError::UnreadableDatabase.into());
            }
            // No CREATE: a missing input must never become an empty database.
            // Read/write access is confined to the temporary copy so SQLite
            // can rebuild the WAL index when an SHM companion is absent.
            let conn =
                Self::open_with_flags(path, ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_NOMUTEX)?;
            conn.configure_cipher(key, profile)?;
            conn.execute_batch("PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;")?;
            // Key setup is lazy. Force an actual page read before returning a
            // usable connection; SQLITE_NOTADB does not prove the key is wrong.
            conn.query_rows("SELECT count(*) FROM sqlite_master;", |_| Ok(()))
                .map_err(|_| SqlCipherError::UnreadableDatabase)?;
            Ok(conn)
        }
    }

    #[cfg(feature = "sqlcipher")]
    fn configure_cipher(&self, key: &SqlCipherKey, profile: SqlCipherProfile) -> Result<()> {
        let mut available = false;
        self.query_rows("PRAGMA cipher_version;", |row| {
            available = row.text(0).is_some_and(|version| !version.is_empty());
            Ok(())
        })?;
        if !available {
            return Err(SqlCipherError::Unavailable.into());
        }
        let literal = key.raw_key_literal();
        // SAFETY: self owns a live SQLite connection. The literal buffer is
        // valid for all 67 bytes during this call; sqlite3_key copies the key.
        // Calling the C API avoids embedding the secret in logged SQL text.
        let rc = unsafe { ffi::sqlite3_key(self.handle, literal.as_ptr().cast(), 67) };
        if rc != ffi::SQLITE_OK {
            return Err(SqlCipherError::KeySetupFailed.into());
        }
        self.execute_batch(profile.settings())?;
        Ok(())
    }

    pub(crate) fn open(path: &Path) -> Result<Self> {
        validate_wal_page_size(path, None)?;
        let conn =
            Self::open_with_flags(path, ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_NOMUTEX)?;
        conn.execute_batch("PRAGMA query_only = ON;")?;
        Ok(conn)
    }

    #[cfg(test)]
    pub(crate) fn create_for_test(path: &Path) -> Result<Self> {
        Self::open_with_flags(
            path,
            ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_CREATE | ffi::SQLITE_OPEN_NOMUTEX,
        )
    }

    fn open_with_flags(path: &Path, flags: i32) -> Result<Self> {
        let path = path.to_string_lossy();
        let path = CString::new(path.as_bytes()).context("SQLite path contains NUL byte")?;
        let mut handle = ptr::null_mut();
        let rc = unsafe { ffi::sqlite3_open_v2(path.as_ptr(), &mut handle, flags, ptr::null()) };

        if rc != ffi::SQLITE_OK {
            let message = if handle.is_null() {
                "failed to allocate SQLite handle".to_string()
            } else {
                sqlite_error(handle)
            };
            if !handle.is_null() {
                unsafe {
                    ffi::sqlite3_close(handle);
                }
            }
            bail!("failed to open SQLite database: {message}");
        }

        Ok(Self { handle })
    }

    pub(crate) fn execute_batch(&self, sql: &str) -> Result<()> {
        let sql = CString::new(sql).context("SQLite SQL contains NUL byte")?;
        let mut errmsg = ptr::null_mut();
        let rc = unsafe {
            ffi::sqlite3_exec(
                self.handle,
                sql.as_ptr(),
                None,
                ptr::null_mut(),
                &mut errmsg,
            )
        };

        if rc != ffi::SQLITE_OK {
            let message = if errmsg.is_null() {
                sqlite_error(self.handle)
            } else {
                let message = unsafe { CStr::from_ptr(errmsg).to_string_lossy().into_owned() };
                unsafe {
                    ffi::sqlite3_free(errmsg.cast());
                }
                message
            };
            bail!("SQLite execution failed: {message}");
        }

        Ok(())
    }

    pub(crate) fn query_rows(
        &self,
        sql: &str,
        mut row_fn: impl FnMut(&SqliteStatement<'_>) -> Result<()>,
    ) -> Result<()> {
        let mut statement = SqliteStatement::prepare(self, sql)?;
        while statement.step()? {
            row_fn(&statement)?;
        }
        Ok(())
    }

    pub(crate) fn schema(&self) -> Result<SqliteSchema> {
        SqliteSchema::load(self)
    }
}

/// Mitigate CVE-2026-119375 before the native library reads staged evidence.
/// SQLCipher hides the database header, so its supported profile supplies the
/// page size. Plain SQLite records 65536 as the special two-byte value 1.
fn validate_wal_page_size(path: &Path, cipher_page_size: Option<u32>) -> Result<()> {
    let mut wal_path = path.as_os_str().to_os_string();
    wal_path.push("-wal");
    let mut wal = match fs::File::open(Path::new(&wal_path)) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("Cannot inspect SQLite WAL"),
    };
    if wal.metadata()?.len() == 0 {
        return Ok(());
    }
    let mut wal_header = [0; 32];
    wal.read_exact(&mut wal_header)
        .context("Truncated SQLite WAL header")?;
    let wal_page_size = u32::from_be_bytes(wal_header[8..12].try_into()?);
    if !matches!(&wal_header[..4], [0x37, 0x7f, 0x06, 0x82 | 0x83])
        || !(512..=65536).contains(&wal_page_size)
        || !wal_page_size.is_power_of_two()
    {
        bail!("Invalid SQLite WAL header");
    }
    let database_page_size = if let Some(size) = cipher_page_size {
        size
    } else {
        let mut header = [0; 18];
        fs::File::open(path)?
            .read_exact(&mut header)
            .context("Truncated SQLite database header with WAL")?;
        if &header[..16] != b"SQLite format 3\0" {
            bail!("Invalid SQLite database header with WAL");
        }
        match u16::from_be_bytes(header[16..18].try_into()?) {
            1 => 65536,
            size => u32::from(size),
        }
    };
    if database_page_size != wal_page_size {
        bail!("SQLite database and WAL page sizes differ");
    }
    Ok(())
}

impl Drop for SqliteConnection {
    fn drop(&mut self) {
        unsafe {
            ffi::sqlite3_close(self.handle);
        }
    }
}

pub(crate) struct SqliteStatement<'conn> {
    conn: &'conn SqliteConnection,
    stmt: *mut ffi::sqlite3_stmt,
}

impl<'conn> SqliteStatement<'conn> {
    fn prepare(conn: &'conn SqliteConnection, sql: &str) -> Result<Self> {
        let sql = CString::new(sql).context("SQLite SQL contains NUL byte")?;
        let mut stmt = ptr::null_mut();
        let rc = unsafe {
            ffi::sqlite3_prepare_v2(conn.handle, sql.as_ptr(), -1, &mut stmt, ptr::null_mut())
        };

        if rc != ffi::SQLITE_OK {
            bail!(
                "failed to prepare SQLite statement: {}",
                sqlite_error(conn.handle)
            );
        }

        Ok(Self { conn, stmt })
    }

    fn step(&mut self) -> Result<bool> {
        let rc = unsafe { ffi::sqlite3_step(self.stmt) };
        match rc {
            ffi::SQLITE_ROW => Ok(true),
            ffi::SQLITE_DONE => Ok(false),
            _ => bail!(
                "SQLite statement failed: {}",
                sqlite_error(self.conn.handle)
            ),
        }
    }

    pub(crate) fn i64(&self, index: i32) -> Option<i64> {
        if self.column_is_null(index) {
            None
        } else {
            Some(unsafe { ffi::sqlite3_column_int64(self.stmt, index) })
        }
    }

    pub(crate) fn f64(&self, index: i32) -> Option<f64> {
        if self.column_is_null(index) {
            None
        } else {
            Some(unsafe { ffi::sqlite3_column_double(self.stmt, index) })
        }
    }

    pub(crate) fn bool(&self, index: i32) -> Option<bool> {
        self.i64(index).map(|value| value != 0)
    }

    pub(crate) fn text(&self, index: i32) -> Option<String> {
        if self.column_is_null(index) {
            return None;
        }

        let ptr = unsafe { ffi::sqlite3_column_text(self.stmt, index) };
        if ptr.is_null() {
            return None;
        }

        let len = unsafe { ffi::sqlite3_column_bytes(self.stmt, index) };
        if len <= 0 {
            return Some(String::new());
        }

        let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        Some(String::from_utf8_lossy(bytes).into_owned())
    }

    pub(crate) fn blob(&self, index: i32) -> Option<Vec<u8>> {
        if self.column_is_null(index) {
            return None;
        }

        let len = unsafe { ffi::sqlite3_column_bytes(self.stmt, index) };
        if len <= 0 {
            return Some(Vec::new());
        }

        let ptr = unsafe { ffi::sqlite3_column_blob(self.stmt, index) };
        if ptr.is_null() {
            return None;
        }

        let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len as usize) };
        Some(bytes.to_vec())
    }

    fn column_is_null(&self, index: i32) -> bool {
        unsafe { ffi::sqlite3_column_type(self.stmt, index) == ffi::SQLITE_NULL }
    }
}

impl Drop for SqliteStatement<'_> {
    fn drop(&mut self) {
        unsafe {
            ffi::sqlite3_finalize(self.stmt);
        }
    }
}

fn sqlite_error(handle: *mut ffi::sqlite3) -> String {
    unsafe {
        CStr::from_ptr(ffi::sqlite3_errmsg(handle))
            .to_string_lossy()
            .into_owned()
    }
}

#[cfg(test)]
mod wal_tests {
    use super::*;

    fn headers(path: &Path, database_size: u16, wal_size: u32) -> std::path::PathBuf {
        let mut header = [0; 100];
        header[..16].copy_from_slice(b"SQLite format 3\0");
        header[16..18].copy_from_slice(&database_size.to_be_bytes());
        fs::write(path, header).unwrap();
        let mut wal = [0; 32];
        wal[..4].copy_from_slice(&[0x37, 0x7f, 0x06, 0x82]);
        wal[8..12].copy_from_slice(&wal_size.to_be_bytes());
        let mut wal_path = path.as_os_str().to_os_string();
        wal_path.push("-wal");
        let wal_path = std::path::PathBuf::from(wal_path);
        fs::write(&wal_path, wal).unwrap();
        wal_path
    }

    #[test]
    fn rejects_mismatched_page_sizes_before_opening_sqlite() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("evidence.sqlite");
        headers(&path, 4096, 1024);
        let error = SqliteConnection::open(&path).err().unwrap();
        assert!(error.to_string().contains("page sizes differ"));
    }

    #[test]
    fn supports_sqlite_page_size_encoding_and_cipher_profiles() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("evidence.sqlite");
        for (database_size, wal_size) in [(512, 512), (4096, 4096), (1, 65536)] {
            headers(&path, database_size, wal_size);
            validate_wal_page_size(&path, None).unwrap();
        }
        for page_size in [1024, 4096] {
            headers(&path, 0, page_size);
            // Encrypted headers are opaque: only the selected cipher profile
            // establishes the expected database page size.
            fs::write(&path, [0xff; 100]).unwrap();
            validate_wal_page_size(&path, Some(page_size)).unwrap();
            assert!(validate_wal_page_size(&path, Some(page_size * 2)).is_err());
        }
    }

    #[test]
    fn handles_absent_empty_and_malformed_wal_headers() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("evidence.sqlite");
        validate_wal_page_size(&path, None).unwrap();
        let wal_path = headers(&path, 4096, 4096);
        fs::write(&wal_path, []).unwrap();
        validate_wal_page_size(&path, None).unwrap();
        for bytes in [&[0; 31][..], &[0; 32][..]] {
            fs::write(&wal_path, bytes).unwrap();
            assert!(validate_wal_page_size(&path, None).is_err());
        }
        for wal_size in [0, 1, 513, 131072, u32::MAX] {
            headers(&path, 4096, wal_size);
            assert!(validate_wal_page_size(&path, None).is_err());
        }
    }
}
