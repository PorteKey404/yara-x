use assert_cmd::{Command, cargo_bin};
use assert_fs::TempDir;
use assert_fs::prelude::*;
use predicates::prelude::*;

#[test]
fn compile_and_scan_aot() {
    let temp_dir = TempDir::new().unwrap();
    let yar_file = temp_dir.child("test.yar");
    let aot_file = temp_dir.child("test.aot");
    yar_file.write_str("rule aot_rule { condition: true }").unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("compile")
        .arg("--aot")
        .arg("-o")
        .arg(aot_file.path())
        .arg(yar_file.path())
        .assert()
        .success();

    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("-C")
        .arg("--aot")
        .arg(aot_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "aot_rule src/tests/testdata/dummy.file",
        ));

    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("-C")
        .arg(aot_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .failure();

    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("--aot")
        .arg(yar_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .failure();
}

/// External variables defined when compiling can be set when scanning an AOT
/// file.
#[test]
fn aot_variables() {
    let temp_dir = TempDir::new().unwrap();
    let aot_file = temp_dir.child("variables.aot");

    Command::new(cargo_bin!("yr"))
        .arg("compile")
        .arg("--aot")
        .arg("--define=float=0.0")
        .arg("--define=int=0")
        .arg("--define=bool=false")
        .arg("-o")
        .arg(aot_file.path())
        .arg("src/tests/testdata/variables.yar")
        .assert()
        .success();

    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("-C")
        .arg("--aot")
        .arg("--define=float=3.14")
        .arg("--define=int=1")
        .arg("--define=bool=true")
        .arg(aot_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .success()
        .stdout("test src/tests/testdata/dummy.file\n");

    // With the values given when compiling, the rule doesn't match.
    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("-C")
        .arg("--aot")
        .arg(aot_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .success()
        .stdout("");

    // Variables that don't exist in the rules are refused.
    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("-C")
        .arg("--aot")
        .arg("--define=unknown=1")
        .arg(aot_file.path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .failure();
}

/// Rules that use modules, loaded from an AOT file, scan a whole directory
/// from several threads.
#[test]
fn aot_scan_directory_threads() {
    let temp_dir = TempDir::new().unwrap();
    let yar_file = temp_dir.child("rules.yar");
    let aot_file = temp_dir.child("rules.aot");
    let data_dir = temp_dir.child("data");
    yar_file
        .write_str(
            r#"
            import "hash"
            rule has_foo { strings: $a = "foo" condition: $a }
            rule md5_foo {
                condition: hash.md5(0, filesize) == "acbd18db4cc2f85cedef654fccc4a4d8"
            }
            "#,
        )
        .unwrap();
    for i in 0..32 {
        let content = match i % 3 {
            0 => "foo",
            1 => "xxfooxx",
            _ => "bar",
        };
        data_dir.child(format!("{i:02}.txt")).write_str(content).unwrap();
    }

    Command::new(cargo_bin!("yr"))
        .arg("compile")
        .arg("--aot")
        .arg("-o")
        .arg(aot_file.path())
        .arg(yar_file.path())
        .assert()
        .success();

    let output = Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("-C")
        .arg("--aot")
        .arg("--threads=4")
        .arg(aot_file.path())
        .arg(data_dir.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let output = String::from_utf8(output).unwrap();
    let mut lines: Vec<&str> = output.lines().collect();
    lines.sort();

    let mut expected = Vec::new();
    for i in 0..32 {
        let path = data_dir.child(format!("{i:02}.txt"));
        let path = path.path().display().to_string();
        match i % 3 {
            0 => {
                expected.push(format!("has_foo {path}"));
                expected.push(format!("md5_foo {path}"));
            }
            1 => expected.push(format!("has_foo {path}")),
            _ => {}
        }
    }
    expected.sort();
    assert_eq!(lines, expected);
}

/// Missing, empty and truncated AOT files are reported as errors.
#[test]
fn aot_bad_files() {
    let temp_dir = TempDir::new().unwrap();
    let aot_file = temp_dir.child("rules.aot");

    Command::new(cargo_bin!("yr"))
        .arg("compile")
        .arg("--aot")
        .arg("-o")
        .arg(aot_file.path())
        .arg("src/tests/testdata/foo.yar")
        .assert()
        .success();
    let aot = std::fs::read(aot_file.path()).unwrap();

    Command::new(cargo_bin!("yr"))
        .arg("scan")
        .arg("-C")
        .arg("--aot")
        .arg(temp_dir.child("missing.aot").path())
        .arg("src/tests/testdata/dummy.file")
        .assert()
        .failure()
        .stderr(predicate::str::contains("can not open"));

    for (name, bytes) in [
        ("empty.aot", &aot[..0]),
        ("header.aot", &aot[..40]),
        ("truncated.aot", &aot[..aot.len() / 2]),
    ] {
        let file = temp_dir.child(name);
        file.write_binary(bytes).unwrap();
        Command::new(cargo_bin!("yr"))
            .arg("scan")
            .arg("-C")
            .arg("--aot")
            .arg(file.path())
            .arg("src/tests/testdata/dummy.file")
            .assert()
            .failure()
            .stderr(predicate::str::contains("error"));
    }
}
