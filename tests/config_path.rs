//! # Config path
//!
//! `-c/--config` names one configuration file: the one it names loads, a
//! repeated flag is refused rather than merged, and the paths the default
//! search walks are the ones it walked before the flag existed.

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

use tempfile::TempDir;

/// The binary, run against a throwaway home and a throwaway set of
/// configuration files.
struct Himalaya {
    home: TempDir,
    configs: TempDir,
}

impl Himalaya {
    fn new() -> Self {
        Self {
            home: TempDir::new().unwrap(),
            configs: TempDir::new().unwrap(),
        }
    }

    /// Writes a configuration declaring one account per given name.
    fn config(&self, name: &str, accounts: &[&str]) -> PathBuf {
        let mut toml = String::new();
        for (n, account) in accounts.iter().enumerate() {
            toml.push_str(&format!(
                "[accounts.{account}]\ndefault = {}\nemail = \"{account}@example.org\"\n",
                n == 0,
            ));
        }

        let path = self.configs.path().join(name);
        fs::write(&path, toml).unwrap();
        path
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_himalaya"))
            .args(args)
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join("xdg"))
            .env_remove("HIMALAYA_CONFIG")
            .env_remove("XDG_CONFIG_DIRS")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }
}

fn ok(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The path is handed over as the platform spells it, drive letter and
/// backslashes included, and nothing splits it.
#[test]
fn one_config_path_is_loaded() {
    let himalaya = Himalaya::new();
    let config = himalaya.config("one.toml", &["first", "second"]);

    let listed = ok(himalaya.run(&["-c", config.to_str().unwrap(), "account", "list"]));
    assert!(listed.contains("first"), "{listed}");
    assert!(listed.contains("second"), "{listed}");

    let listed = ok(himalaya.run(&["--config", config.to_str().unwrap(), "account", "list"]));
    assert!(listed.contains("first"), "{listed}");
}

#[test]
fn a_repeated_config_flag_is_refused() {
    let himalaya = Himalaya::new();
    let first = himalaya.config("first.toml", &["only_in_the_first"]);
    let second = himalaya.config("second.toml", &["only_in_the_second"]);

    // NOTE: both spellings name the same argument, so mixing them is
    // repeating it too.
    for [one, other] in [["-c", "-c"], ["--config", "--config"], ["-c", "--config"]] {
        let output = himalaya.run(&[
            one,
            first.to_str().unwrap(),
            other,
            second.to_str().unwrap(),
            "account",
            "list",
        ]);
        assert!(!output.status.success());

        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains("cannot be used multiple times"), "{err}");

        // NOTE: nothing is merged, so neither file is read at all.
        let out = String::from_utf8_lossy(&output.stdout);
        assert!(!out.contains("only_in_the_first"), "{out}");
        assert!(!out.contains("only_in_the_second"), "{out}");
    }
}

/// The order `$XDG_CONFIG_HOME`, `$HOME/.config` then `$HOME/.<project>rc`
/// is the one the loader walks, and naming no path still walks it.
#[cfg(unix)]
#[test]
fn without_the_flag_the_default_paths_are_walked_in_order() {
    let himalaya = Himalaya::new();

    let xdg = himalaya.home.path().join("xdg/himalaya");
    fs::create_dir_all(&xdg).unwrap();
    fs::write(
        xdg.join("config.toml"),
        "[accounts.from_xdg]\ndefault = true\n",
    )
    .unwrap();
    fs::write(
        himalaya.home.path().join(".himalayarc"),
        "[accounts.from_rc]\ndefault = true\n",
    )
    .unwrap();

    let listed = ok(himalaya.run(&["account", "list"]));
    assert!(listed.contains("from_xdg"), "{listed}");
    assert!(!listed.contains("from_rc"), "{listed}");

    fs::remove_file(xdg.join("config.toml")).unwrap();

    let listed = ok(himalaya.run(&["account", "list"]));
    assert!(listed.contains("from_rc"), "{listed}");
}
