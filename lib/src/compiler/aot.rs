//! Ahead-of-time (AOT) files: rules plus their native code, loaded without
//! ever making writable memory executable.
//!
//! An AOT file looks like this:
//!
//! ```text
//! offset  size  content
//! 0       8     MAGIC
//! 8       8     VERSION
//! 16      8     length of the serialized rules
//! 24      8     start of `.text`, relative to the start of the image
//! 32      8     length of `.text`
//! 40      ...   serialized rules (`Rules::serialize`, without native code)
//! ...     ...   zero padding up to the next multiple of ALIGN
//! ...     ...   wasmtime module image (`Module::serialize`)
//! ```
//!
//! When loading, [`AotImage`] maps the image from the file. The image is
//! read-only, except for `.text`, which is mapped read+execute straight from
//! the file. No page is ever writable and executable. When wasmtime later
//! publishes the code, [`AotCodeMemory`] calls `mprotect(PROT_READ|PROT_EXEC)`
//! on pages that are already read+execute, which changes nothing and is
//! allowed even where W^X is strictly enforced (`PR_SET_MDWE`, systemd's
//! `MemoryDenyWriteExecute`): those only refuse to add `PROT_EXEC` to a
//! mapping that doesn't have it yet.

#[cfg(all(
    feature = "aot",
    not(all(target_os = "linux", target_arch = "x86_64"))
))]
compile_error!("`aot` requires Linux x86_64");

// An AOT file already contains the native code. With
// `native-code-serialization` the rules inside it would carry a second copy,
// which would be loaded with the JIT (writable, then executable) and then
// thrown away.
#[cfg(all(feature = "aot", feature = "native-code-serialization"))]
compile_error!(
    "`aot` and `native-code-serialization` can't be enabled together"
);

#[cfg(feature = "aot")]
pub(crate) use imp::{AotImage, configure};

#[cfg(all(test, feature = "aot"))]
mod tests;

#[cfg(feature = "aot")]
mod imp {
    use std::fs::File;
    use std::io::Error;
    use std::ops::Range;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;
    use std::path::Path;
    use std::ptr::NonNull;
    use std::sync::Arc;

    use crate::compiler::Rules;
    use crate::errors::SerializationError;
    use crate::wasm;

    pub(super) const MAGIC: &[u8; 8] = b"YARAXAOT";
    pub(super) const VERSION: u64 = 2;
    const HEADER_LEN: u64 = 40;
    const ALIGN: u64 = 0x10000;
    const PAGE: usize = 4096;

    /// Makes code executable for wasmtime.
    ///
    /// wasmtime needs a custom code memory to publish modules loaded with
    /// [`wasmtime::Module::deserialize_raw`], because it can't change the
    /// protection of memory it doesn't own. This one has no state: it gives
    /// read+execute to whatever range wasmtime asks for.
    ///
    /// * Code compiled in this process (JIT): the pages are read-only, and
    ///   become read+execute, like wasmtime's default behaviour.
    /// * Code from an AOT file: the pages were mapped read+execute from the
    ///   file by [`AotImage::map`], so the call is a no-op.
    ///
    /// Some W^X policies refuse every `mprotect(PROT_EXEC)`, even one that
    /// changes nothing: systemd's `MemoryDenyWriteExecute=` when it falls
    /// back to seccomp (kernels without `PR_SET_MDWE`), SELinux without
    /// `execmem`, etc. When `mprotect` fails, the range is accepted anyway if
    /// it is already read+execute and not writable, which is only true of
    /// AOT code.
    pub(crate) struct AotCodeMemory;

    impl wasmtime::CustomCodeMemory for AotCodeMemory {
        fn required_alignment(&self) -> usize {
            PAGE
        }

        fn publish_executable(
            &self,
            ptr: *const u8,
            len: usize,
        ) -> wasmtime::Result<()> {
            if unsafe {
                libc::mprotect(
                    ptr as *mut _,
                    len,
                    libc::PROT_READ | libc::PROT_EXEC,
                )
            } == 0
            {
                return Ok(());
            }
            let e = Error::last_os_error();
            // verifying if the reason the mprotect call failed is because
            // the memory page is already R-X due to AOT feature
            if is_read_exec(ptr as usize..ptr as usize + len) {
                return Ok(());
            }
            let msg = format!("cannot make code executable: {e}");
            Err(Error::new(e.kind(), msg).into())
        }

        // wasmtime calls this when a module is dropped, just before its
        // memory is unmapped, so there is nothing to undo. It would also be
        // called to patch code in place, which yara-x never does.
        fn unpublish_executable(
            &self,
            _ptr: *const u8,
            _len: usize,
        ) -> wasmtime::Result<()> {
            Ok(())
        }
    }

    /// Tells whether every page of `range` is mapped read+execute and not
    /// writable, according to `/proc/self/maps`.
    fn is_read_exec(range: Range<usize>) -> bool {
        let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
            return false;
        };
        // The lines are sorted by address and don't overlap: walk them,
        // moving `next` forward while the mappings cover the range.
        let mut next = range.start;
        for line in maps.lines() {
            let Some((addrs, rest)) = line.split_once(' ') else {
                return false;
            };
            let Some((start, end)) = addrs.split_once('-') else {
                return false;
            };
            let (Ok(start), Ok(end)) = (
                usize::from_str_radix(start, 16),
                usize::from_str_radix(end, 16),
            ) else {
                return false;
            };
            if end <= next {
                continue;
            }
            if start > next || !rest.starts_with("r-x") {
                return false;
            }
            next = end;
            if next >= range.end {
                return true;
            }
        }
        false
    }

    pub(crate) fn configure(config: &mut wasmtime::Config) {
        config.with_custom_code_memory(Some(Arc::new(AotCodeMemory)));
    }

    /// A wasmtime module image mapped from an AOT file.
    ///
    /// The whole image is mapped read-only, then its `.text` is mapped again,
    /// read+execute, from the same place in the file. The memory belongs to
    /// this struct and is unmapped when it is dropped, so the module that
    /// uses it must be dropped first.
    pub(crate) struct AotImage {
        map: memmap2::Mmap,
        /// Address range of `.text`, empty if there is no code.
        text: Range<usize>,
    }

    impl AotImage {
        /// Maps the image that starts at `offset` in `file` and runs until
        /// the end of the file. `text` is the `.text` range, relative to the
        /// start of the image.
        ///
        /// # Safety
        ///
        /// The file must not change while the image is alive.
        unsafe fn map(
            file: &File,
            offset: u64,
            text: Range<usize>,
        ) -> Result<Self, SerializationError> {
            let map = unsafe {
                memmap2::MmapOptions::new()
                    .offset(offset)
                    .map_copy_read_only(file)?
            };
            if !text.start.is_multiple_of(PAGE) || text.end > map.len() {
                return Err(SerializationError::InvalidFormat);
            }
            let base = map.as_ptr() as usize;
            let image = Self { map, text: base + text.start..base + text.end };
            if !image.text.is_empty() {
                let code = unsafe {
                    libc::mmap(
                        image.text.start as *mut _,
                        image.text.len(),
                        libc::PROT_READ | libc::PROT_EXEC,
                        libc::MAP_PRIVATE | libc::MAP_FIXED,
                        file.as_raw_fd(),
                        (offset + text.start as u64) as libc::off_t,
                    )
                };
                if code == libc::MAP_FAILED {
                    // `image.map` unmaps the whole range when dropped.
                    let e = Error::last_os_error();
                    // EPERM: usually a filesystem mounted with `noexec`.
                    let msg = format!(
                        "cannot map the code of the AOT file as executable \
                         (is the file on a `noexec` filesystem?): {e}"
                    );
                    return Err(Error::new(e.kind(), msg).into());
                }
            }
            Ok(image)
        }

        fn as_ptr(&self) -> NonNull<[u8]> {
            NonNull::from(&self.map[..])
        }
    }

    fn read_u64(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    impl Rules {
        /// Serializes the rules and their native code as an AOT file.
        pub fn serialize_aot(&self) -> Result<Vec<u8>, SerializationError> {
            let module = &self.wasm_mod().0;
            let image = module.serialize().map_err(|e| anyhow::anyhow!(e))?;
            let text_start = module.text().as_ptr() as u64
                - module.image_range().start as u64;
            let text_len = module.text().len() as u64;
            let rules = self.serialize()?;

            let mut bytes = MAGIC.to_vec();
            for n in [VERSION, rules.len() as u64, text_start, text_len] {
                bytes.extend_from_slice(&n.to_le_bytes());
            }
            bytes.extend_from_slice(&rules);
            bytes.resize(
                (bytes.len() as u64).next_multiple_of(ALIGN) as usize,
                0,
            );
            bytes.extend_from_slice(&image);
            Ok(bytes)
        }

        /// Loads an AOT file without compiling anything. The file must be
        /// trusted and must not change while the rules are alive.
        pub fn deserialize_aot_file<P: AsRef<Path>>(
            path: P,
        ) -> Result<Self, SerializationError> {
            Self::deserialize_aot(File::open(path)?)
        }

        /// Same as [`Rules::deserialize_aot_file`], from a file that is
        /// already open. The file is read from its start, wherever its
        /// cursor is.
        pub fn deserialize_aot(
            file: File,
        ) -> Result<Self, SerializationError> {
            let mut header = [0; HEADER_LEN as usize];
            file.read_exact_at(&mut header, 0)
                .map_err(|_| SerializationError::InvalidFormat)?;
            if &header[..8] != MAGIC || read_u64(&header, 8) != VERSION {
                return Err(SerializationError::InvalidFormat);
            }
            let rules_len = read_u64(&header, 16);
            let text_start = read_u64(&header, 24);
            let text_len = read_u64(&header, 32);

            let file_len = file.metadata()?.len();
            let offset = HEADER_LEN
                .checked_add(rules_len)
                .and_then(|n| n.checked_next_multiple_of(ALIGN))
                .filter(|o| *o < file_len)
                .ok_or(SerializationError::InvalidFormat)?;
            let text = text_start
                .checked_add(text_len)
                .filter(|end| *end <= file_len - offset)
                .map(|end| text_start as usize..end as usize)
                .ok_or(SerializationError::InvalidFormat)?;

            let mut bytes = vec![0; rules_len as usize];
            file.read_exact_at(&mut bytes, HEADER_LEN)?;
            let image = unsafe { AotImage::map(&file, offset, text.clone())? };

            let mut rules = Rules::deserialize_impl(&bytes, false)?;
            // `serialize_aot` never stores native code in the rules. If they
            // have some, it was loaded with the JIT (writable, then
            // executable): refuse the file rather than use it.
            if rules.compiled_wasm_mod.is_some() {
                return Err(SerializationError::InvalidFormat);
            }
            let module = unsafe {
                wasmtime::Module::deserialize_raw(
                    wasm::get_engine(),
                    image.as_ptr(),
                )
            }
            .map_err(|e| anyhow::anyhow!(e))?;

            // The code wasmtime runs must be the code that was mapped
            // read+execute from the file. This is a consistency check on the
            // header, done after wasmtime has published the module: if it
            // fails, the module and the image are dropped on return.
            let code = module.text().as_ptr_range();
            if code.start as usize != image.text.start
                || code.end as usize != image.text.end
            {
                return Err(SerializationError::InvalidFormat);
            }

            rules.compiled_wasm_mod = Some(wasm::runtime::Module(module));
            rules._aot_image = Some(image);
            Ok(rules)
        }
    }
}
