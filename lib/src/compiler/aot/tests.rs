#[cfg(test)]
mod tests {
    use super::super::imp::{MAGIC, VERSION};
    use crate::compiler::Rules;
    use crate::errors::SerializationError;
    use crate::{Scanner, compile};
    use std::fs;
    use std::path::Path;

    /// Returns the permissions and the path of the mapping that contains `addr`,
    /// from `/proc/self/maps`, or `None` if `addr` is not mapped.
    fn mapping(addr: usize) -> Option<(String, String)> {
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        for line in maps.lines() {
            let mut fields = line.split_whitespace();
            let (start, end) = fields.next().unwrap().split_once('-').unwrap();
            let start = usize::from_str_radix(start, 16).unwrap();
            let end = usize::from_str_radix(end, 16).unwrap();
            if start <= addr && addr < end {
                let perms = fields.next().unwrap().to_string();
                let path = fields.nth(3).unwrap_or("").to_string();
                return Some((perms, path));
            }
        }
        None
    }

    fn assert_invalid(path: &Path) {
        assert!(matches!(
            Rules::deserialize_aot_file(path).err().unwrap(),
            SerializationError::InvalidFormat
        ));
    }

    #[test]
    fn aot_file() {
        let rules =
            compile(r#"rule test { strings: $a = "foo" condition: $a }"#)
                .unwrap();
        let dir = std::env::temp_dir()
            .join(format!("yara-x-aot-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.aot");
        let aot = rules.serialize_aot().unwrap();
        fs::write(&path, &aot).unwrap();

        let aot_rules = Rules::deserialize_aot_file(&path).unwrap();
        let mut scanner = Scanner::new(&aot_rules);
        assert_eq!(
            scanner.scan(b"xxfooxx").unwrap().matching_rules().len(),
            1
        );
        assert_eq!(scanner.scan(b"bar").unwrap().matching_rules().len(), 0);

        // The code wasmtime runs is mapped read+execute straight from the AOT
        // file: it never went through writable memory.
        let text = aot_rules.wasm_mod().0.text().as_ptr_range();
        let text = text.start as usize..text.end as usize;
        let aot_path = fs::canonicalize(&path).unwrap();
        let (perms, mapped) = mapping(text.start).unwrap();
        assert!(perms.starts_with("r-x"), "{perms}");
        assert_eq!(Path::new(&mapped), aot_path);

        // Dropping the rules unmaps the image.
        drop(scanner);
        drop(aot_rules);
        assert!(
            mapping(text.start).is_none_or(|(_, p)| Path::new(&p) != aot_path)
        );

        // `.text` past the end of the image.
        let mut text_too_long = aot.clone();
        text_too_long[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        // `.text` not page-aligned.
        let mut text_unaligned = aot.clone();
        text_unaligned[24..32].copy_from_slice(&1u64.to_le_bytes());
        // `.text` aligned and inside the image, but not where wasmtime finds it.
        let mut text_moved = aot.clone();
        let text_start = u64::from_le_bytes(aot[24..32].try_into().unwrap());
        let text_len = u64::from_le_bytes(aot[32..40].try_into().unwrap());
        let moved = text_start.saturating_sub(4096);
        assert_ne!(moved, text_start);
        text_moved[24..32].copy_from_slice(&moved.to_le_bytes());
        text_moved[32..40].copy_from_slice(&text_len.to_le_bytes());

        for (name, bytes) in [
            ("rules.yarc", rules.serialize().unwrap()),
            ("bad.aot", [&MAGIC[..], &[0xff; 8]].concat()),
            ("short.aot", [&MAGIC[..], &[0; 8]].concat()),
            (
                "old_version.aot",
                [&MAGIC[..], &(VERSION - 1).to_le_bytes(), &aot[16..]]
                    .concat(),
            ),
            ("text_too_long.aot", text_too_long),
            ("text_unaligned.aot", text_unaligned),
            ("text_moved.aot", text_moved),
        ] {
            fs::write(dir.join(name), bytes).unwrap();
            assert_invalid(&dir.join(name));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Turns on `PR_SET_MDWE`: the kernel refuses to make memory executable
    /// unless it already is. Returns `false` if the kernel is older than 6.3.
    fn deny_wx_mdwe() -> bool {
        const PR_SET_MDWE: libc::c_int = 65;
        const PR_MDWE_REFUSE_EXEC_GAIN: libc::c_ulong = 1;
        unsafe {
            libc::prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) == 0
        }
    }

    /// Installs the seccomp filter that systemd's `MemoryDenyWriteExecute=`
    /// uses when `PR_SET_MDWE` is not available: `EPERM` for `mmap` with
    /// `PROT_WRITE|PROT_EXEC`, and for any `mprotect`/`pkey_mprotect` with
    /// `PROT_EXEC`, even on memory that is already executable. The filter only
    /// applies to the calling thread, which is the one that runs the test.
    fn deny_wx_seccomp() -> bool {
        const LD_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
        const JEQ: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
        const AND: u16 = 0x54; // BPF_ALU | BPF_AND | BPF_K
        const RET: u16 = 0x06; // BPF_RET | BPF_K
        const ALLOW: u32 = 0x7fff_0000; // SECCOMP_RET_ALLOW
        const DENY: u32 = 0x0005_0000 | libc::EPERM as u32; // SECCOMP_RET_ERRNO
        const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
        // Offsets in `struct seccomp_data`.
        const NR: u32 = 0;
        const ARCH: u32 = 4;
        const PROT: u32 = 16 + 2 * 8; // low half of args[2]

        let f = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
        let mut filter = [
            f(LD_ABS, 0, 0, ARCH),
            f(JEQ, 1, 0, AUDIT_ARCH_X86_64),
            f(RET, 0, 0, ALLOW),
            f(LD_ABS, 0, 0, NR),
            f(JEQ, 3, 0, libc::SYS_mprotect as u32),
            f(JEQ, 2, 0, libc::SYS_pkey_mprotect as u32),
            f(JEQ, 5, 0, libc::SYS_mmap as u32),
            f(RET, 0, 0, ALLOW),
            // mprotect, pkey_mprotect: deny PROT_EXEC.
            f(LD_ABS, 0, 0, PROT),
            f(AND, 0, 0, libc::PROT_EXEC as u32),
            f(JEQ, 4, 3, libc::PROT_EXEC as u32),
            // mmap: deny PROT_WRITE|PROT_EXEC.
            f(LD_ABS, 0, 0, PROT),
            f(AND, 0, 0, (libc::PROT_WRITE | libc::PROT_EXEC) as u32),
            f(JEQ, 1, 0, (libc::PROT_WRITE | libc::PROT_EXEC) as u32),
            f(RET, 0, 0, ALLOW),
            f(RET, 0, 0, DENY),
        ];
        let prog = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                && libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &prog as *const libc::sock_fprog,
                ) == 0
        }
    }

    /// Loads and runs AOT files in a process where making memory executable is
    /// forbidden by `deny_wx`. That can't be undone, so the test runs itself
    /// again (`test`, its full name) in a child process that calls `deny_wx`.
    fn strict_wx(test: &str, deny_wx: fn() -> bool) {
        const CHILD: &str = "YARA_X_AOT_STRICT_WX_FILE";

        if let Ok(path) = std::env::var(CHILD) {
            if !deny_wx() {
                eprintln!("W^X policy not supported, skipping");
                return;
            }
            // Rules compiled to native code in this process can't run anymore...
            let yarc =
                fs::read(Path::new(&path).with_extension("yarc")).unwrap();
            assert!(Rules::deserialize(yarc).is_err());
            // ... but code loaded from an AOT file can.
            let rules = Rules::deserialize_aot_file(&path).unwrap();
            let mut scanner = Scanner::new(&rules);
            assert_eq!(
                scanner.scan(b"xxfooxx").unwrap().matching_rules().len(),
                1
            );
            // Including rules that call into the host (modules, globals). The
            // expected matches were computed by the parent with the JIT.
            let complex = Path::new(&path).with_extension("complex");
            let expected =
                fs::read_to_string(complex.with_extension("expected"))
                    .unwrap();
            let rules = Rules::deserialize_aot_file(&complex).unwrap();
            assert_eq!(format!("{:?}", complex_matches(&rules)), expected);
            return;
        }

        let dir = TempDir::new(test);
        let rules =
            compile(r#"rule test { strings: $a = "foo" condition: $a }"#)
                .unwrap();
        let path = dir.write("rules.aot", &rules.serialize_aot().unwrap());
        dir.write("rules.yarc", &rules.serialize().unwrap());
        let complex = complex_rules();
        dir.write("rules.complex", &complex.serialize_aot().unwrap());
        dir.write(
            "rules.expected",
            format!("{:?}", complex_matches(&complex)).as_bytes(),
        );

        let status =
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &format!("compiler::aot::tests::{test}")])
                .env(CHILD, &path)
                .status()
                .unwrap();
        assert!(status.success());
    }

    #[test]
    fn aot_file_strict_wx_mdwe() {
        strict_wx("aot_file_strict_wx_mdwe", deny_wx_mdwe);
    }

    #[test]
    fn aot_file_strict_wx_seccomp() {
        strict_wx("aot_file_strict_wx_seccomp", deny_wx_seccomp);
    }

    /// A temporary directory, unique to the process and the test, removed when
    /// dropped, even if the test fails.
    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(test: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("yara-x-aot-{test}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        /// Writes `bytes` to `name` in the directory and returns its path.
        fn write(&self, name: &str, bytes: &[u8]) -> std::path::PathBuf {
            let path = self.0.join(name);
            fs::write(&path, bytes).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const SIMPLE: &str = r#"rule test { strings: $a = "foo" condition: $a }"#;

    /// Rules that use modules, external globals, regexps, hex patterns,
    /// loops and several namespaces, so that the native code calls into the
    /// host and has more than a trivial `.text`.
    fn complex_rules() -> Rules {
        let mut compiler = crate::Compiler::new();
        compiler
            .define_global("ext_int", 0i64)
            .unwrap()
            .define_global("ext_str", "")
            .unwrap()
            .define_global("ext_bool", false)
            .unwrap();
        compiler
        .add_source(
            r#"
            import "math"
            import "hash"
            rule str { strings: $a = "foo" condition: $a }
            rule re { strings: $a = /b[a-z]{2}r/ condition: #a == 2 }
            rule hex { strings: $a = { 41 ?? 43 } condition: $a at 0 }
            rule ext { condition: ext_int == 42 and ext_str == "yes" and ext_bool }
            rule entropy { condition: math.entropy(0, filesize) > 2.0 }
            rule md5 {
                condition: hash.md5(0, 3) == "902fbdd2b1df0c4f70b4a5d23525e932"
            }
            rule loop {
                strings: $a = "x"
                condition: for any i in (1..#a) : (@a[i] > 10)
            }
            rule uses_other { condition: str and re }
            "#,
        )
        .unwrap();
        compiler.new_namespace("other");
        compiler
            .add_source(r#"rule str { strings: $a = "bar" condition: $a }"#)
            .unwrap();
        compiler.build()
    }

    /// Inputs for [`complex_rules`], with the globals to set before scanning.
    const COMPLEX_INPUTS: &[(&[u8], i64, &str, bool)] = &[
        (b"ABCfoo bazr bxyr", 42, "yes", true),
        (b"ABC xxxxxxxxxxxxxxxx", 42, "yes", false),
        (b"zzz foo bar", 0, "", false),
        (b"", 42, "no", true),
    ];

    /// Returns the sorted `namespace:rule` names matched by each input in
    /// [`COMPLEX_INPUTS`].
    fn complex_matches(rules: &Rules) -> Vec<Vec<String>> {
        let mut scanner = Scanner::new(rules);
        COMPLEX_INPUTS
            .iter()
            .map(|(data, int, s, b)| {
                scanner
                    .set_global("ext_int", *int)
                    .unwrap()
                    .set_global("ext_str", *s)
                    .unwrap()
                    .set_global("ext_bool", *b)
                    .unwrap();
                let mut names: Vec<String> = scanner
                    .scan(data)
                    .unwrap()
                    .matching_rules()
                    .map(|r| format!("{}:{}", r.namespace(), r.identifier()))
                    .collect();
                names.sort();
                names
            })
            .collect()
    }

    /// The `.text` range of the rules' native code.
    fn text_range(rules: &Rules) -> std::ops::Range<usize> {
        let text = rules.wasm_mod().0.text().as_ptr_range();
        text.start as usize..text.end as usize
    }

    /// Asserts that the native code of `rules` is mapped read+execute from
    /// `path`.
    fn assert_text_from(rules: &Rules, path: &Path) {
        let text = text_range(rules);
        let path = fs::canonicalize(path).unwrap();
        // Check the first and the last page of `.text`.
        for addr in [text.start, text.end - 1] {
            let (perms, mapped) = mapping(addr).unwrap();
            assert!(perms.starts_with("r-x"), "{perms}");
            assert_eq!(Path::new(&mapped), path);
        }
    }

    /// Rules with modules, globals and several namespaces behave exactly like
    /// the same rules compiled with the JIT.
    #[test]
    fn aot_file_complex_rules() {
        let dir = TempDir::new("complex");
        let rules = complex_rules();
        let expected = complex_matches(&rules);
        // Make sure the inputs exercise the rules: every rule matches at least
        // once, and not every rule matches every time.
        let all: std::collections::HashSet<_> =
            expected.iter().flatten().collect();
        assert_eq!(all.len(), 9, "{expected:?}");
        assert!(expected.iter().all(|m| m.len() < 9), "{expected:?}");

        let path = dir.write("complex.aot", &rules.serialize_aot().unwrap());
        let aot_rules = Rules::deserialize_aot_file(&path).unwrap();
        assert_text_from(&aot_rules, &path);
        assert_eq!(complex_matches(&aot_rules), expected);
        assert_eq!(aot_rules.iter().len(), rules.iter().len());
        assert_eq!(
            aot_rules.imports().collect::<Vec<_>>(),
            rules.imports().collect::<Vec<_>>()
        );
    }

    /// A rule set without any rule still produces a valid AOT file.
    #[test]
    fn aot_file_no_rules() {
        let dir = TempDir::new("empty");
        let rules = compile("").unwrap();
        let path = dir.write("empty.aot", &rules.serialize_aot().unwrap());
        let aot_rules = Rules::deserialize_aot_file(&path).unwrap();
        let mut scanner = Scanner::new(&aot_rules);
        assert_eq!(scanner.scan(b"foo").unwrap().matching_rules().len(), 0);
    }

    /// `deserialize_aot` reads the file from its start, wherever the cursor of
    /// the `File` is.
    #[test]
    fn aot_file_cursor_not_at_start() {
        use std::io::{Read, Seek, SeekFrom};

        let dir = TempDir::new("cursor");
        let rules = compile(SIMPLE).unwrap();
        let path = dir.write("rules.aot", &rules.serialize_aot().unwrap());

        let mut at_end = std::fs::File::open(&path).unwrap();
        at_end.seek(SeekFrom::End(0)).unwrap();
        let mut in_header = fs::File::open(&path).unwrap();
        in_header.read_exact(&mut [0; 13]).unwrap();

        for file in [at_end, in_header] {
            let aot_rules = Rules::deserialize_aot(file).unwrap();
            let mut scanner = Scanner::new(&aot_rules);
            assert_eq!(
                scanner.scan(b"xxfooxx").unwrap().matching_rules().len(),
                1
            );
        }
    }

    /// Truncated or inconsistent files are refused with an error, without
    /// crashing.
    #[test]
    fn aot_file_truncated() {
        let dir = TempDir::new("truncated");
        let aot = compile(SIMPLE).unwrap().serialize_aot().unwrap();
        let rules_len = u64::from_le_bytes(aot[16..24].try_into().unwrap());
        let text_start = u64::from_le_bytes(aot[24..32].try_into().unwrap());
        let text_len = u64::from_le_bytes(aot[32..40].try_into().unwrap());
        let offset = (40 + rules_len).next_multiple_of(0x10000) as usize;
        let text_end = offset + (text_start + text_len) as usize;
        assert!(text_end <= aot.len());

        let with_rules_len = |n: u64| {
            let mut bytes = aot.clone();
            bytes[16..24].copy_from_slice(&n.to_le_bytes());
            bytes
        };

        for (name, bytes) in [
            ("empty", Vec::new()),
            ("header_only", aot[..40].to_vec()),
            ("header_cut", aot[..39].to_vec()),
            ("no_image", aot[..offset].to_vec()),
            ("rules_cut", aot[..40 + rules_len as usize / 2].to_vec()),
            ("image_one_byte", aot[..offset + 1].to_vec()),
            ("text_cut", aot[..text_end - 1].to_vec()),
            ("image_cut", aot[..aot.len() - 1].to_vec()),
            ("image_half", aot[..offset + (aot.len() - offset) / 2].to_vec()),
            // The image would start at the end of the file.
            ("rules_len_to_eof", with_rules_len(aot.len() as u64 - 40)),
            // The image would start past the end of the file.
            ("rules_len_past_eof", with_rules_len(aot.len() as u64)),
            ("rules_len_max", with_rules_len(u64::MAX)),
            ("rules_len_short", with_rules_len(rules_len - 1)),
            ("rules_len_zero", with_rules_len(0)),
        ] {
            let path = dir.write(&format!("{name}.aot"), &bytes);
            assert!(
                Rules::deserialize_aot_file(&path).is_err(),
                "{name} was loaded"
            );
        }

        // A file that is not there.
        assert!(matches!(
            Rules::deserialize_aot_file(dir.0.join("missing.aot")),
            Err(SerializationError::IoError(_))
        ));
    }

    /// Several AOT rule sets, including the same file loaded twice, live at the
    /// same time, are scanned from several threads at once, and are dropped in
    /// any order.
    #[test]
    fn aot_file_many() {
        let dir = TempDir::new("many");
        let simple_path = dir.write(
            "simple.aot",
            &compile(SIMPLE).unwrap().serialize_aot().unwrap(),
        );
        let complex = complex_rules();
        let expected = complex_matches(&complex);
        let complex_path =
            dir.write("complex.aot", &complex.serialize_aot().unwrap());
        drop(complex);

        let a = Rules::deserialize_aot_file(&simple_path).unwrap();
        let b = Rules::deserialize_aot_file(&complex_path).unwrap();
        let c = Rules::deserialize_aot_file(&simple_path).unwrap();
        let d = Rules::deserialize_aot_file(&complex_path).unwrap();
        // JIT rules created while AOT rules are alive also work.
        let jit = compile(SIMPLE).unwrap();

        // Each load has its own mapping.
        assert_ne!(text_range(&a).start, text_range(&c).start);
        assert_ne!(text_range(&b).start, text_range(&d).start);
        for (rules, path) in
            [(&a, &simple_path), (&b, &complex_path), (&c, &simple_path)]
        {
            assert_text_from(rules, path);
        }

        std::thread::scope(|s| {
            for _ in 0..4 {
                for rules in [&a, &c, &jit] {
                    s.spawn(move || {
                        let mut scanner = Scanner::new(rules);
                        for _ in 0..50 {
                            assert_eq!(
                                scanner
                                    .scan(b"xxfooxx")
                                    .unwrap()
                                    .matching_rules()
                                    .len(),
                                1
                            );
                            assert_eq!(
                                scanner
                                    .scan(b"bar")
                                    .unwrap()
                                    .matching_rules()
                                    .len(),
                                0
                            );
                        }
                    });
                }
                for rules in [&b, &d] {
                    let expected = &expected;
                    s.spawn(move || {
                        for _ in 0..20 {
                            assert_eq!(&complex_matches(rules), expected);
                        }
                    });
                }
            }
        });

        // Dropping one load of a file leaves the other one working.
        let (a_text, d_text) = (text_range(&a), text_range(&d));
        drop(a);
        drop(d);
        let unmapped = |text: &std::ops::Range<usize>, path: &Path| {
            let path = fs::canonicalize(path).unwrap();
            mapping(text.start).is_none_or(|(_, p)| Path::new(&p) != path)
        };
        assert!(unmapped(&a_text, &simple_path));
        assert!(unmapped(&d_text, &complex_path));
        assert_text_from(&c, &simple_path);
        assert_text_from(&b, &complex_path);
        assert_eq!(complex_matches(&b), expected);
        let mut scanner = Scanner::new(&c);
        assert_eq!(
            scanner.scan(b"xxfooxx").unwrap().matching_rules().len(),
            1
        );
        drop(scanner);
        drop(c);
        drop(b);
    }

    /// Rules loaded from an AOT file can be written to an AOT file again, and
    /// the result loads and behaves the same.
    #[test]
    fn aot_file_reserialize() {
        let dir = TempDir::new("reserialize");
        let rules = complex_rules();
        let expected = complex_matches(&rules);
        let first = dir.write("first.aot", &rules.serialize_aot().unwrap());
        let aot_rules = Rules::deserialize_aot_file(&first).unwrap();
        let second =
            dir.write("second.aot", &aot_rules.serialize_aot().unwrap());
        drop(aot_rules);
        let aot_rules = Rules::deserialize_aot_file(&second).unwrap();
        assert_text_from(&aot_rules, &second);
        assert_eq!(complex_matches(&aot_rules), expected);
        // Rules loaded from an AOT file can also be serialized as usual, and
        // loaded with the JIT.
        let yarc = Rules::deserialize(aot_rules.serialize().unwrap()).unwrap();
        assert_eq!(complex_matches(&yarc), expected);
    }
}
