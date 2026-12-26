//! `astra-manifest-probe` — the daemon's manifest parse, as a subprocess.
//!
//! One JSON object in on stdin, one JSON object out on stdout. It never touches
//! the network, never reads a path it was not handed, and never writes a file.
//! The bot pipes it two strings it has already lifted out of a `.astraplugin`
//! **in memory** — `plugin.toml` and `MANIFEST.json` — and gets back either a
//! description of the plugin or a list of coded findings.
//!
//! # Why this exists at all
//!
//! Because `plugin.toml` has exactly one definition, and it is
//! [`astra_plugin_manifest::PluginManifest`] — the type the daemon deserializes
//! on the install path. A registry that judged manifests with its own parser
//! would be judging a different language than the one users run: that is how
//! `ui_panels` shipped in three examples and declared nothing at all
//! (see the crate's `capabilities.rs`). So the registry does not have a parser.
//! It has this, and this has the crate.
//!
//! # Why the findings are coded here and not upstream
//!
//! The crate answers `Result<PluginManifest>`: valid or not, with a sentence for
//! a human. The bot has to say *which* rule a stranger broke, in a code that
//! `docs/BOT-CHECKS.md` documents and that never changes wording, so the issue
//! comment is actionable and the failure class is greppable. So this file maps
//! the crate's error text onto codes — and [`tests`] asserts every mapping
//! against a manifest that really produces it. Reword an upstream message and
//! the mapping does not silently degrade to `E_MANIFEST_INVALID`: the test
//! turns red.
//!
//! # What it deliberately does not decide
//!
//! Anything that needs more than the manifest text: digests, attestations,
//! ownership, typosquatting, the archive's shape. Those live in the JS half,
//! which owns the bytes. This process is pure and total — same input, same
//! output, no ambient authority.

use std::io::Read;

use astra_plugin_manifest::{
    CAPABILITY_NAMES, PERMISSION_NAMES, PluginManifest, is_reserved_device_name, platform_key_for,
};
use serde::{Deserialize, Serialize};

/// What the bot sends. Unknown members are refused: a request this build does
/// not understand must not be answered as though it had been understood.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    /// The exact bytes of `plugin.toml` as they sit in the bundle.
    plugin_toml: String,
    /// The exact bytes of `MANIFEST.json`, when the caller has them.
    #[serde(default)]
    manifest_json: Option<String>,
    /// "Would this install on Astra X?" — asked, never assumed. This binary is
    /// not an Astra (the crate's `astra-host` feature is off here), so there is
    /// no host version to read; the bot supplies the floor it wants tested.
    #[serde(default)]
    host_astra_version: Option<String>,
}

#[derive(Debug, Serialize)]
struct Finding {
    level: &'static str,
    code: &'static str,
    message: String,
}

impl Finding {
    fn error(code: &'static str, message: impl Into<String>) -> Self {
        Self { level: "error", code, message: message.into() }
    }
    fn warn(code: &'static str, message: impl Into<String>) -> Self {
        Self { level: "warn", code, message: message.into() }
    }
}

/// Everything the bot derives a listing from. Every field here comes out of the
/// bundle, which is covered by the attestation — nothing is taken from a form.
#[derive(Debug, Serialize)]
struct ManifestFacts {
    id: String,
    name: String,
    version: String,
    description: String,
    author: String,
    license: String,
    homepage: String,
    min_astra_version: String,
    call_timeout_secs: Option<u64>,
    capabilities: Vec<String>,
    entry_command: String,
    entry_args: Vec<String>,
    entry_cwd: String,
    entry_runtimes: Vec<String>,
    platform_os: Vec<String>,
    platform_arch: Vec<String>,
    /// The registry artifact key `[platform]` implies, when it implies exactly
    /// one. `null` means "the manifest does not pin a single host" — which is
    /// normal for a `noarch` plugin and is decided from `MANIFEST.platform`, not
    /// from here.
    platform_key: Option<String>,
    dependencies: std::collections::BTreeMap<String, String>,
    ui_contribution_ids: Vec<String>,
    has_config_schema: bool,
    /// The tools `[tools.danger]` declares Low (`<tool> = "low"`), sorted and
    /// unique. Astra runs such a tool without asking only when the release's
    /// signed review mark is `reviewed`, so a review has to cover exactly this
    /// list; the bot records it on the version record for that reason.
    low_tools: Vec<String>,
    /// `[plugin] languages`: the languages the author says its interface speaks, two-letter
    /// codes, sorted and unique. Empty when the author said nothing readable.
    languages: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Response {
    schema: &'static str,
    ok: bool,
    findings: Vec<Finding>,
    manifest: Option<ManifestFacts>,
    /// The vocabulary this build accepts, echoed so the JS half never has to
    /// carry a second copy of the capability list to render a hint with.
    known_capabilities: &'static [&'static str],
}

const RESULT_SCHEMA: &str = "astra.manifest-probe.result/1";

fn main() {
    let mut raw = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
        emit(Response {
            schema: RESULT_SCHEMA,
            ok: false,
            findings: vec![Finding::error("E_PROBE_INPUT", format!("cannot read stdin: {e}"))],
            manifest: None,
            known_capabilities: CAPABILITY_NAMES,
        });
        std::process::exit(2);
    }

    let request: Request = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(e) => {
            emit(Response {
                schema: RESULT_SCHEMA,
                ok: false,
                findings: vec![Finding::error(
                    "E_PROBE_INPUT",
                    format!("the request is not a valid probe request: {e}"),
                )],
                manifest: None,
                known_capabilities: CAPABILITY_NAMES,
            });
            std::process::exit(2);
        }
    };

    let response = probe(&request);
    let ok = response.ok;
    emit(response);
    // 0 = the manifest is acceptable, 1 = it is not, 2 = the probe itself
    // failed. The bot distinguishes all three: "the plugin is bad" and "our
    // tooling is bad" must never render as the same comment to a stranger.
    std::process::exit(if ok { 0 } else { 1 });
}

fn emit(response: Response) {
    println!("{}", serde_json::to_string(&response).expect("Response is serializable"));
}

fn probe(request: &Request) -> Response {
    let mut findings = Vec::new();

    // ── `kind` and `requires`: reserved, and asked first ────────────────────
    //
    // The crate at the pin parses a manifest that says `kind =
    // "game-integration"` as a plugin and says nothing, because its top level
    // is permissive by design (manifest.rs, `PluginManifest`). So the question
    // is asked here, of the text, before the crate's answer can make it moot.
    // An item of another kind is not shaped like a plugin either, and its
    // author needs to hear about the kind rather than about a missing `[entry]`.
    if let Some(refusal) = reserved_item_keys(&request.plugin_toml) {
        return Response {
            schema: RESULT_SCHEMA,
            ok: false,
            findings: vec![refusal],
            manifest: None,
            known_capabilities: CAPABILITY_NAMES,
        };
    }

    // ── the parse, by the daemon's own code ─────────────────────────────────
    //
    // `from_str` is `toml::from_str` + `validate()`, and it is the constructor
    // the install path uses. Calling the two halves separately would be a
    // second opinion; there is only one opinion here.
    //
    // An unknown `[capabilities]` key is a WARNING since step R5 (contract
    // 7.0.0): the SDK may know a capability this pin does not, and refusing
    // the release guards no one. The unknown keys are struck from a copy of
    // the text and the daemon's own parse runs again on it, so the listing
    // carries only capabilities this pin can name; anything else the crate
    // refuses is still refused, by the crate.
    let refused = |findings: Vec<Finding>| Response {
        schema: RESULT_SCHEMA,
        ok: false,
        findings,
        manifest: None,
        known_capabilities: CAPABILITY_NAMES,
    };
    let manifest = match PluginManifest::from_str(&request.plugin_toml) {
        Ok(m) => m,
        Err(e) => {
            let first = classify(&e);
            let retry = (first.code == "E_CAPABILITY_UNKNOWN")
                .then(|| strip_unknown_capabilities(&request.plugin_toml))
                .flatten();
            match retry {
                Some((text, struck)) => match PluginManifest::from_str(&text) {
                    Ok(m) => {
                        findings.push(Finding::warn(
                            "E_CAPABILITY_UNKNOWN",
                            format!(
                                "[capabilities] names {}, which this registry's copy of the daemon's \
                                 manifest crate does not know; it is left out of the listing, and an \
                                 Astra that does not know it either declares nothing for it. The \
                                 vocabulary is: {}.",
                                struck.join(", "),
                                CAPABILITY_NAMES.join(", ")
                            ),
                        ));
                        m
                    }
                    Err(e) => {
                        findings.push(classify(&e));
                        return refused(findings);
                    }
                },
                None => {
                    findings.push(first);
                    return refused(findings);
                }
            }
        }
    };

    // ── the rules the crate exposes as predicates ───────────────────────────
    //
    // `validate()` already refused a reserved device name, so reaching this
    // with one would mean the crate changed under us. Asserted rather than
    // assumed: this is the id that becomes `<plugins_dir>/<id>/` and is passed
    // to `remove_dir_all`, and a check that silently stopped running is the
    // failure mode the whole trust chain is built to avoid.
    if is_reserved_device_name(&manifest.plugin.id) {
        findings.push(Finding::error(
            "E_ID_RESERVED_DEVICE",
            format!(
                "plugin.id '{}' is a reserved Windows device name. It would name the console \
                 device instead of a directory on every Windows install.",
                manifest.plugin.id
            ),
        ));
    }

    // ── MANIFEST.json must describe the same plugin as plugin.toml ──────────
    //
    // §5.3-D: the daemon asserts these agree at install. A bundle where they do
    // not is a bundle whose listing describes one plugin and whose extracted
    // directory is another, and the registry is the last place that can say so
    // before a user's machine does.
    if let Some(json) = &request.manifest_json {
        match serde_json::from_str::<serde_json::Value>(json) {
            Ok(v) => {
                let bundle_id = v.get("plugin_id").and_then(|x| x.as_str());
                let bundle_version = v.get("version").and_then(|x| x.as_str());
                if let Some(bid) = bundle_id
                    && bid != manifest.plugin.id
                {
                    findings.push(Finding::error(
                        "E_TOML_MANIFEST_DISAGREE",
                        format!(
                            "MANIFEST.json says plugin_id {bid:?} and plugin.toml says {:?}. \
                             The daemon installs under the manifest's id and starts what \
                             plugin.toml describes; when they differ, one of the two is a lie.",
                            manifest.plugin.id
                        ),
                    ));
                }
                if let Some(bv) = bundle_version
                    && bv != manifest.plugin.version
                {
                    findings.push(Finding::error(
                        "E_TOML_MANIFEST_DISAGREE",
                        format!(
                            "MANIFEST.json says version {bv:?} and plugin.toml says {:?}.",
                            manifest.plugin.version
                        ),
                    ));
                }
                // The entry command the daemon executes comes from MANIFEST.json
                // on the install path. A plugin.toml that names a different one
                // is not a rejection — plugin.toml's copy is what `astra-plugin
                // dev` runs — but it means the reviewed thing and the executed
                // thing are not the same file.
                if let Some(cmd) =
                    v.get("entry").and_then(|e| e.get("command")).and_then(|c| c.as_str())
                    && cmd != manifest.entry.command
                {
                    findings.push(Finding::warn(
                        "W_ENTRY_COMMAND_DISAGREE",
                        format!(
                            "MANIFEST.json runs {cmd:?}; plugin.toml declares {:?}. The daemon \
                             executes the manifest's.",
                            manifest.entry.command
                        ),
                    ));
                }
            }
            Err(e) => findings.push(Finding::error(
                "E_MANIFEST_INVALID",
                format!("MANIFEST.json is not valid JSON: {e}"),
            )),
        }
    }

    // ── "would it install on the Astra we publish for?" ─────────────────────
    if let Some(host) = &request.host_astra_version
        && let Err(e) = manifest.check_min_astra_version(host)
    {
        findings.push(Finding::error("E_MIN_ASTRA_TOO_NEW", e.to_string()));
    }

    // A single-host manifest gets its registry key derived here, by the same
    // function the daemon looks the download up with. Silence when `[platform]`
    // names more than one host or none: that is `noarch`, and the archive's
    // `MANIFEST.platform` decides it, not this.
    let platform_key = match (manifest.platform.os.as_slice(), manifest.platform.arch.as_slice()) {
        ([os], [arch]) => match platform_key_for(os, arch) {
            Ok(key) => Some(key.to_string()),
            Err(e) => {
                findings.push(Finding::error(
                    "E_PLATFORM_UNSUPPORTED",
                    format!(
                        "{e} A bundle published for a host Astra ships no daemon for has nothing \
                         to run on."
                    ),
                ));
                None
            }
        },
        _ => None,
    };

    let facts = ManifestFacts {
        id: manifest.plugin.id.clone(),
        name: manifest.plugin.name.clone(),
        version: manifest.plugin.version.clone(),
        description: manifest.plugin.description.clone(),
        author: manifest.plugin.author.clone(),
        license: manifest.plugin.license.clone(),
        homepage: manifest.plugin.homepage.clone(),
        min_astra_version: manifest.plugin.min_astra_version.clone(),
        call_timeout_secs: manifest.plugin.call_timeout_secs,
        capabilities: manifest.capabilities.as_list().into_iter().map(String::from).collect(),
        entry_command: manifest.entry.command.clone(),
        entry_args: manifest.entry.args.clone(),
        entry_cwd: manifest.entry.cwd.clone(),
        entry_runtimes: manifest.entry.runtimes.clone(),
        platform_os: manifest.platform.os.clone(),
        platform_arch: manifest.platform.arch.clone(),
        platform_key,
        dependencies: manifest.dependencies.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        ui_contribution_ids: manifest
            .ui
            .as_ref()
            .map(|u| u.contributions.iter().map(|c| c.id.clone()).collect())
            .unwrap_or_default(),
        has_config_schema: manifest.config.is_some(),
        low_tools: manifest.tool_danger().low.into_iter().collect(),
        languages: declared_languages(&request.plugin_toml),
    };

    Response {
        schema: RESULT_SCHEMA,
        ok: !findings.iter().any(|f| f.level == "error"),
        findings,
        manifest: Some(facts),
        known_capabilities: CAPABILITY_NAMES,
    }
}

/// `[plugin] languages`, read here because the crate at the pin does not know the key.
///
/// It is what a card tells a person before installing, so a list with one entry that is no
/// language code says nothing at all: half a list would claim a language is missing. Never a
/// refusal: `astra-plugin check` is where the author hears about it.
fn declared_languages(plugin_toml: &str) -> Vec<String> {
    let Ok(top) = plugin_toml.parse::<toml::Table>() else { return Vec::new() };
    let Some(list) = top.get("plugin").and_then(|p| p.get("languages")).and_then(|l| l.as_array())
    else {
        return Vec::new();
    };
    let code = |v: &toml::Value| {
        v.as_str().filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_lowercase())).map(String::from)
    };
    let read: Option<std::collections::BTreeSet<String>> = list.iter().map(code).collect();
    read.filter(|r| r.len() <= 32).unwrap_or_default().into_iter().collect()
}

/// `kind` and `requires`, reserved and failing closed (contract 3.14.0).
///
/// **The same rule as Astra's own `check_reserved_keys`** in
/// `astra-rs/astra-plugin-manifest/src/manifest.rs`, so that the registry
/// refuses exactly what Astra refuses, in the same order and with the same
/// sentences, the subject changed from "this version of Astra" to "this
/// registry":
///
///   * `kind` absent or the string `"plugin"` passes; another string is "this
///     item is a <kind>", and anything that is not a string is refused by type;
///   * `requires` absent, an empty array, an empty table or a string that is
///     empty after trimming passes; anything else is refused;
///   * both keys are top-level keys, and `kind` is asked first.
///
/// The crate has the function itself since AstraPlugins 23134b8; the probe keeps
/// only the registry's sentences, and `the_probes_reservation_agrees_with_the_crates_own`
/// holds the two to one verdict. A file that is not TOML is not judged here; the crate names
/// that below, exactly as it did before the reservation.
fn reserved_item_keys(plugin_toml: &str) -> Option<Finding> {
    let top = plugin_toml.parse::<toml::Table>().ok()?;
    let refuse = |message: String| Some(Finding::error("E_KIND_UNSUPPORTED", message));
    match top.get("kind") {
        None => {}
        Some(toml::Value::String(k)) if k == "plugin" => {}
        Some(toml::Value::String(k)) => {
            return refuse(format!("this item is a {k}; this registry lists plugins only for now."));
        }
        Some(other) => {
            return refuse(format!("`kind` must be a string such as \"plugin\", not {}", other.type_str()));
        }
    }
    let empty = match top.get("requires") {
        None => true,
        Some(toml::Value::Array(a)) => a.is_empty(),
        Some(toml::Value::Table(t)) => t.is_empty(),
        Some(toml::Value::String(s)) => s.trim().is_empty(),
        Some(_) => false,
    };
    if !empty {
        return refuse(
            "this item requires other items, and this registry cannot list dependencies yet.".to_string(),
        );
    }
    None
}

/// `plugin.toml` with every `[capabilities]` key the pinned crate does not know
/// struck out, and the keys struck, or None when there is nothing to strike
/// (the unknown field is elsewhere, or the text does not parse as TOML).
fn strip_unknown_capabilities(plugin_toml: &str) -> Option<(String, Vec<String>)> {
    let mut top = plugin_toml.parse::<toml::Table>().ok()?;
    let caps = top.get_mut("capabilities")?.as_table_mut()?;
    let struck: Vec<String> = caps
        .keys()
        .filter(|k| !CAPABILITY_NAMES.contains(&k.as_str()))
        .cloned()
        .collect();
    if struck.is_empty() {
        return None;
    }
    for k in &struck {
        caps.remove(k);
    }
    Some((toml::to_string(&top).ok()?, struck))
}

/// The crate's prose, mapped onto a code the docs describe and a stranger can
/// grep for.
///
/// The whole error chain is searched, not just the outermost message: `from_str`
/// wraps a `toml` error in "Failed to parse plugin.toml", so the sentence that
/// names the actual problem is one or two levels down.
///
/// Every arm is covered by a test that feeds in a manifest which really produces
/// it. That is the only thing keeping this from rotting into
/// `E_MANIFEST_INVALID` for everything the day someone rewords a message
/// upstream.
fn classify(err: &anyhow::Error) -> Finding {
    let text = err.chain().map(|c| c.to_string()).collect::<Vec<_>>().join(": ");
    let lower = text.to_ascii_lowercase();

    if lower.contains("reserved windows device name") {
        return Finding::error(
            "E_ID_RESERVED_DEVICE",
            format!(
                "{text}\nPick another id. `con`, `prn`, `aux`, `nul`, `com1`-`com9` and \
                 `lpt1`-`lpt9` name devices on Windows, not directories."
            ),
        );
    }
    if lower.contains("must not end with a dot or space") {
        return Finding::error(
            "E_ID_CHARSET",
            format!("{text}\nWindows strips a trailing dot or space, so the id and the directory it creates would not be the same string."),
        );
    }
    if lower.contains("plugin.id must be lowercase") {
        return Finding::error(
            "E_ID_CHARSET",
            format!("{text}\nThe id becomes a directory name on every user's disk: lowercase letters, digits and hyphens only."),
        );
    }
    if lower.contains("min_astra_version") {
        return Finding::error(
            "E_MIN_ASTRA_INVALID",
            format!("{text}\nWrite a plain semver version, e.g. `min_astra_version = \"0.9.0\"`. A value that does not parse is a requirement that requires nothing."),
        );
    }
    if lower.contains("entry.command is required") {
        return Finding::error(
            "E_ENTRY_COMMAND_MISSING",
            format!("{text}\nAdd an `[entry]` section with the program the daemon should run."),
        );
    }
    if lower.contains("is required") {
        return Finding::error(
            "E_MANIFEST_FIELD_MISSING",
            format!("{text}\nEvery listing needs `plugin.id`, `plugin.name` and `plugin.version`."),
        );
    }
    // An unknown `[capabilities]` key. `deny_unknown_fields` is what makes this
    // an error instead of a silent "no capabilities enabled", and the crate's
    // `explain_unknown_capability` already puts the correct name in the text.
    if lower.contains("unknown field") && lower.contains("capabilit") {
        return Finding::error(
            "E_CAPABILITY_UNKNOWN",
            format!(
                "{text}\nThe vocabulary is: {}.",
                CAPABILITY_NAMES.join(", ")
            ),
        );
    }
    if lower.contains("unknown field") {
        return Finding::error("E_CAPABILITY_UNKNOWN", text);
    }
    Finding::error("E_MANIFEST_INVALID", text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(toml: &str) -> Request {
        Request {
            plugin_toml: toml.to_string(),
            manifest_json: None,
            host_astra_version: None,
        }
    }

    fn codes(r: &Response) -> Vec<&'static str> {
        r.findings.iter().map(|f| f.code).collect()
    }

    const GOOD: &str = r#"
[plugin]
id = "dice-roller"
name = "Dice Roller"
version = "0.2.0"
description = "Rolls dice"
license = "MIT"
min_astra_version = "0.9.0"

[entry]
command = "./bin/dice_roller"

[capabilities]
tools = true
triggers = true

[platform]
os = ["linux"]
arch = ["x86_64"]
"#;

    #[test]
    fn a_conforming_manifest_yields_facts_and_no_findings() {
        let r = probe(&req(GOOD));
        assert!(r.ok, "{:?}", r.findings);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        let m = r.manifest.expect("facts");
        assert_eq!(m.id, "dice-roller");
        assert_eq!(m.version, "0.2.0");
        assert_eq!(m.capabilities, vec!["tools", "triggers"]);
        assert_eq!(m.platform_key.as_deref(), Some("linux-x64"));
        assert_eq!(m.entry_command, "./bin/dice_roller");
        assert_eq!(m.license, "MIT");
    }

    /// The whole reason this binary is Rust. `ui_panels` is the name the CLI's
    /// fork invented; three shipped examples declared it and the daemon read no
    /// capabilities from any of them. A registry that used its own parser would
    /// list those plugins as capable of nothing and say nothing about it.
    #[test]
    fn the_capability_that_drifted_is_named_and_left_out() {
        // Step R5 (contract 7.0.0): a warning that still publishes, never a
        // silent drop. Watched failing: with the retry removed from `probe`,
        // `r.ok` is false.
        let toml = GOOD.replace("tools = true", "ui_panels = true");
        let r = probe(&req(&toml));
        assert!(r.ok, "{:?}", r.findings);
        assert_eq!(codes(&r), vec!["E_CAPABILITY_UNKNOWN"]);
        assert_eq!(r.findings[0].level, "warn");
        assert!(r.findings[0].message.contains("ui_panels"), "{}", r.findings[0].message);
        assert!(
            r.findings[0].message.contains("ui_contributions"),
            "the correct name must be in the message: {}",
            r.findings[0].message
        );
        let m = r.manifest.expect("facts");
        assert_eq!(m.capabilities, vec!["triggers"], "the unknown key is left out, the known one kept");
    }

    #[test]
    fn only_unknown_capability_keys_are_struck_and_anything_else_the_crate_refuses_stays_refused() {
        // Nothing to strike: every capability is known, so the retry never runs.
        assert!(strip_unknown_capabilities(GOOD).is_none());
        // A struck key leaves a manifest the crate still judges whole: an
        // unknown capability beside an empty entry command is still refused.
        let toml = GOOD
            .replace("tools = true", "ui_panels = true")
            .replace(r#"command = "./bin/dice_roller""#, r#"command = """#);
        let r = probe(&req(&toml));
        assert!(!r.ok, "{:?}", r.findings);
        assert_eq!(codes(&r), vec!["E_ENTRY_COMMAND_MISSING"]);
    }

    /// Each of these asserts one arm of `classify` against a manifest that
    /// really produces it. Reword a message in the crate and the arm stops
    /// matching — which shows up here, not as a stranger receiving
    /// `E_MANIFEST_INVALID` for a problem the bot could have named.
    #[test]
    fn every_classified_message_is_produced_by_a_real_manifest() {
        for (id, expected) in [
            ("con", "E_ID_RESERVED_DEVICE"),
            ("com1", "E_ID_RESERVED_DEVICE"),
            ("Dice-Roller", "E_ID_CHARSET"),
            ("../evil", "E_ID_CHARSET"),
            ("dice.", "E_ID_CHARSET"),
        ] {
            let toml = GOOD.replace(r#"id = "dice-roller""#, &format!(r#"id = "{id}""#));
            let r = probe(&req(&toml));
            assert_eq!(codes(&r), vec![expected], "id {id:?} -> {:?}", r.findings);
        }

        let toml = GOOD.replace(r#"min_astra_version = "0.9.0""#, r#"min_astra_version = "nightly""#);
        assert_eq!(codes(&probe(&req(&toml))), vec!["E_MIN_ASTRA_INVALID"]);

        let toml = GOOD.replace(r#"command = "./bin/dice_roller""#, r#"command = """#);
        assert_eq!(codes(&probe(&req(&toml))), vec!["E_ENTRY_COMMAND_MISSING"]);

        let toml = GOOD.replace(r#"name = "Dice Roller""#, r#"name = """#);
        assert_eq!(codes(&probe(&req(&toml))), vec!["E_MANIFEST_FIELD_MISSING"]);
    }

    #[test]
    fn a_manifest_json_naming_another_plugin_is_refused() {
        let mut r = req(GOOD);
        r.manifest_json = Some(
            r#"{"plugin_id":"not-dice-roller","version":"0.2.0","entry":{"command":"./bin/dice_roller"}}"#
                .to_string(),
        );
        let out = probe(&r);
        assert!(!out.ok);
        assert_eq!(codes(&out), vec!["E_TOML_MANIFEST_DISAGREE"]);
    }

    #[test]
    fn a_manifest_json_at_another_version_is_refused() {
        let mut r = req(GOOD);
        r.manifest_json = Some(r#"{"plugin_id":"dice-roller","version":"9.9.9"}"#.to_string());
        assert_eq!(codes(&probe(&r)), vec!["E_TOML_MANIFEST_DISAGREE"]);
    }

    /// Not a rejection: `astra-plugin dev` runs plugin.toml's command and the
    /// daemon runs the manifest's, so the two legitimately differ during
    /// development. It is still worth saying that the reviewed program and the
    /// executed program are different files.
    #[test]
    fn a_different_entry_command_in_the_bundle_manifest_warns_only() {
        let mut r = req(GOOD);
        r.manifest_json =
            Some(r#"{"plugin_id":"dice-roller","version":"0.2.0","entry":{"command":"./bin/other"}}"#.to_string());
        let out = probe(&r);
        assert!(out.ok, "{:?}", out.findings);
        assert_eq!(codes(&out), vec!["W_ENTRY_COMMAND_DISAGREE"]);
    }

    /// The floor is asked for, never assumed: this build is not an Astra, so
    /// "which Astra?" is the caller's question to answer.
    #[test]
    fn the_astra_floor_is_only_compared_when_the_caller_names_one() {
        let toml = GOOD.replace(r#"min_astra_version = "0.9.0""#, r#"min_astra_version = "99.0.0""#);
        let out = probe(&req(&toml));
        assert!(out.ok, "no host named, nothing to compare: {:?}", out.findings);

        let mut r = req(&toml);
        r.host_astra_version = Some("0.9.0".to_string());
        let out = probe(&r);
        assert!(!out.ok);
        assert_eq!(codes(&out), vec!["E_MIN_ASTRA_TOO_NEW"]);
        assert!(out.findings[0].message.contains("99.0.0"));
    }

    /// An Intel Mac or arm64 Linux/Windows bundle has no host: Astra's release
    /// workflow builds no daemon for those, so listing it would publish a file
    /// nobody can run. (`GOOD` is `x86_64`, so `macos` here is an Intel Mac.)
    #[test]
    fn a_platform_with_no_astra_daemon_is_refused() {
        let toml = GOOD.replace(r#"os = ["linux"]"#, r#"os = ["macos"]"#);
        let out = probe(&req(&toml));
        assert!(!out.ok);
        assert_eq!(codes(&out), vec!["E_PLATFORM_UNSUPPORTED"]);
    }

    /// A Mac on Apple silicon is a host since 2026-11-10, and the key is the
    /// crate's, so it is the one `tools/lib/platform.mjs` supports and the one
    /// the daemon looks the download up under.
    #[test]
    fn an_apple_silicon_bundle_gets_the_macos_arm64_key() {
        let toml = GOOD
            .replace(r#"os = ["linux"]"#, r#"os = ["macos"]"#)
            .replace(r#"arch = ["x86_64"]"#, r#"arch = ["aarch64"]"#);
        let out = probe(&req(&toml));
        assert!(out.ok, "{:?}", out.findings);
        assert_eq!(out.manifest.expect("facts").platform_key.as_deref(), Some("macos-arm64"));
    }

    /// `noarch` is the interpreted-language case and it is not an error: the
    /// key comes from the archive's `MANIFEST.platform`, and a manifest with no
    /// `[platform]` section pins no host by design.
    #[test]
    fn a_manifest_with_no_platform_section_pins_no_key_and_is_fine() {
        let toml = GOOD
            .replace(r#"os = ["linux"]"#, "")
            .replace(r#"arch = ["x86_64"]"#, "")
            .replace(r#"command = "./bin/dice_roller""#, r#"command = "node""#);
        let out = probe(&req(&toml));
        assert!(out.ok, "{:?}", out.findings);
        assert_eq!(out.manifest.expect("facts").platform_key, None);
    }

    // ── `kind` and `requires`: reserved, failing closed (contract 3.14.0) ───

    /// `GOOD` with `lines` as top-level keys. TOML files a key under the last
    /// table header above it, so a top-level key has to come before `[plugin]`.
    fn top(lines: &str) -> String {
        format!("{lines}\n{GOOD}")
    }

    fn refusal(toml: &str) -> String {
        let r = probe(&req(toml));
        assert!(!r.ok, "not refused: {toml}");
        assert_eq!(codes(&r), vec!["E_KIND_UNSUPPORTED"], "{toml}");
        assert!(r.manifest.is_none(), "a refused kind yields no facts to derive a listing from");
        r.findings[0].message.clone()
    }

    const KIND_REFUSED: &str = "this item is a game-integration; this registry lists plugins only for now.";
    const REQUIRES_REFUSED: &str =
        "this item requires other items, and this registry cannot list dependencies yet.";

    /// The reason the key is reserved and not merely documented: the crate at
    /// the pin parses this manifest as a plugin and says nothing about `kind`,
    /// so without the probe's question it would be listed as one.
    #[test]
    fn a_kind_other_than_plugin_is_refused_by_name() {
        let toml = top(r#"kind = "game-integration""#);
        // The crate at the pin refuses this too now, in the client's words; the
        // probe asks first so that the registry's words are the ones an author reads.
        assert!(PluginManifest::from_str(&toml).is_err(), "the crate refuses a kind: {toml}");
        assert_eq!(refusal(&toml), KIND_REFUSED);
        for kind in ["Plugin", "plugin ", "", "plugins"] {
            assert_eq!(
                refusal(&top(&format!("kind = {kind:?}"))),
                format!("this item is a {kind}; this registry lists plugins only for now."),
            );
        }
    }

    #[test]
    fn no_kind_and_kind_plugin_both_pass() {
        for toml in [GOOD.to_string(), top(r#"kind = "plugin""#)] {
            let r = probe(&req(&toml));
            assert!(r.ok, "{toml}\n{:?}", r.findings);
            assert!(r.findings.is_empty(), "{:?}", r.findings);
            assert_eq!(r.manifest.expect("facts").id, "dice-roller");
        }
    }

    /// A kind that is not a string is refused by its type, in the client's
    /// own sentence, which names no party and so needs no adapting.
    #[test]
    fn a_kind_that_is_not_a_string_is_refused_by_type() {
        for (value, ty) in [
            (r#"["plugin"]"#, "array"),
            ("[]", "array"),
            ("5", "integer"),
            ("1.5", "float"),
            ("true", "boolean"),
            (r#"{ name = "plugin" }"#, "table"),
            ("1979-05-27", "datetime"),
        ] {
            assert_eq!(
                refusal(&top(&format!("kind = {value}"))),
                format!("`kind` must be a string such as \"plugin\", not {ty}"),
                "kind = {value}"
            );
        }
    }

    /// Empty is what the client calls empty: an empty array, an empty table,
    /// or a string with nothing in it but whitespace.
    #[test]
    fn requires_absent_or_empty_passes_and_anything_else_is_refused() {
        for value in ["[]", "{}", r#""""#, r#""  ""#] {
            for toml in [top(&format!("requires = {value}")), top(&format!("kind = \"plugin\"\nrequires = {value}"))] {
                let r = probe(&req(&toml));
                assert!(r.ok && r.findings.is_empty(), "{toml}\n{:?}", r.findings);
            }
        }
        for value in [
            r#"[{ id = "x", range = "^1" }]"#,
            r#"["x"]"#,
            r#""x""#,
            r#"{ id = "x" }"#,
            "1",
            "false",
        ] {
            assert_eq!(refusal(&top(&format!("requires = {value}"))), REQUIRES_REFUSED, "requires = {value}");
        }
        // `[[requires]]` after every other table is the same top-level array,
        // spelled the way a long list usually is.
        let toml = format!("{GOOD}\n[[requires]]\nid = \"x\"\nrange = \"^1\"\n");
        assert_eq!(refusal(&toml), REQUIRES_REFUSED);
    }

    /// The reservation is the client's, key for key: top-level keys, as the
    /// crate reserves them. A `kind` inside `[plugin]` is a key the crate
    /// ignores, and the registry judging it would be a second opinion about a
    /// language that has one definition. Pinned, so widening it is a decision
    /// taken on both sides and not on one.
    #[test]
    fn the_reservation_is_the_top_level_keys_as_the_client_reserves_them() {
        let nested = GOOD.replacen("[plugin]\n", "[plugin]\nkind = \"game-integration\"\n", 1);
        let r = probe(&req(&nested));
        assert!(r.ok && r.findings.is_empty(), "{:?}", r.findings);

        let mut with_json = req(GOOD);
        with_json.manifest_json = Some(r#"{"plugin_id":"dice-roller","version":"0.2.0","kind":"game-integration"}"#.to_string());
        assert!(probe(&with_json).findings.is_empty(), "MANIFEST.json is not where the keys are reserved");
    }

    /// The kind is the first question, and `kind` is asked before `requires`,
    /// as the client asks them. An item of another kind is not shaped like a
    /// plugin, and an author told about its missing `[entry]` has been told the
    /// wrong thing. TOML that does not parse is still the crate's to name, so a
    /// broken file reads exactly as it did before the reservation.
    #[test]
    fn the_kind_is_asked_before_the_plugin_shape() {
        // The proposal's own example (astra-bepinex docs/GAME-INTEGRATIONS.md §4).
        let item = r#"
id = "astra.peak"
kind = "game-integration"
version = "1.0.0"
requires = [{ id = "astra.unity-foundation", range = ">=1.2, <2" }]
[target]
game = { steam_appid = 3527290, product = "PEAK" }
"#;
        assert_eq!(refusal(item), KIND_REFUSED);
        assert_eq!(refusal(&item.replace(r#"kind = "game-integration""#, "")), REQUIRES_REFUSED);

        let broken = top("kind = ");
        assert_eq!(codes(&probe(&req(&broken))), vec!["E_MANIFEST_INVALID"]);
    }

    /// The probe keeps its own sentences ("this registry lists plugins only for
    /// now") but the crate at the pin now has the rule itself, `check_reserved_keys`
    /// (AstraPlugins 23134b8). So the two are held to one verdict: over every case
    /// above, the crate refuses exactly when the probe does. A copy that drifted
    /// from the definition it was copied from would judge manifests by a second rule.
    #[test]
    fn the_probes_reservation_agrees_with_the_crates_own() {
        use astra_plugin_manifest::check_reserved_keys;
        let cases: Vec<String> = [
            "", r#"kind = "plugin""#, r#"kind = "game-integration""#, r#"kind = "Plugin""#, r#"kind = """#,
            "kind = 5", r#"kind = ["plugin"]"#, "requires = []", "requires = {}", r#"requires = """#,
            r#"requires = "  ""#, r#"requires = [{ id = "x", range = "^1" }]"#, r#"requires = "x""#,
            "requires = 1", "requires = false",
        ]
        .iter()
        .map(|c| top(c))
        .collect();
        for toml in &cases {
            let raw: toml::Table = toml.parse().expect("the case is TOML");
            let crate_refuses = check_reserved_keys(raw.get("kind"), raw.get("requires")).is_err();
            let probe_refuses = reserved_item_keys(toml).is_some();
            assert_eq!(crate_refuses, probe_refuses, "the crate and the probe disagree about:\n{toml}");
        }
    }

    /// The sections the CLI's fork silently dropped. If any of them stops
    /// reaching the bot, the registry starts publishing listings that describe
    /// less than the plugin is.
    #[test]
    fn the_whole_manifest_reaches_the_bot() {
        let toml = r#"
[plugin]
id = "kitchen-sink"
name = "Kitchen Sink"
version = "1.2.3"
author = "Astra Team"
license = "Apache-2.0"
homepage = "https://example.invalid/"
call_timeout_secs = 180

[entry]
command = "{venv}/python"
args = ["-m", "sink"]
runtimes = ["python"]

[dependencies]
astra-plugin-sdk = ">=0.6,<0.7"

[config]
schema = "{}"

[ui]
[[ui.contributions]]
id = "sink-panel"
"#;
        let m = probe(&req(toml)).manifest.expect("facts");
        assert_eq!(m.call_timeout_secs, Some(180));
        assert_eq!(m.entry_args, vec!["-m", "sink"]);
        assert_eq!(m.entry_runtimes, vec!["python"]);
        assert_eq!(m.dependencies.get("astra-plugin-sdk").map(String::as_str), Some(">=0.6,<0.7"));
        assert_eq!(m.ui_contribution_ids, vec!["sink-panel"]);
        assert!(m.has_config_schema);
        assert_eq!(m.license, "Apache-2.0");
    }

    /// Every permission id the JS half puts in front of an author must be one
    /// the daemon actually has.
    ///
    /// `bot/lib/rpcscan.mjs` tells a submitter which declaration would make an
    /// undeclared host call legitimate. It is JavaScript, so it cannot import
    /// [`astra_plugin_manifest::PERMISSION_NAMES`], and it drifted exactly the
    /// way an uncheckable copy does: it carried `get_daemon_info`, an id in no
    /// vocabulary anywhere. An author following that hint would have declared a
    /// key the daemon files as unrecognised and §4.3's consent sheet renders as
    /// "not recognised by this version" — a scary box on a store page, bought
    /// for a call that needs no permission at all.
    ///
    /// This test is in Rust because Rust is where the vocabulary lives. It reads
    /// the JS as text for the same reason the daemon's consistency canaries do:
    /// the alternative is a fourth copy of the list.
    #[test]
    fn every_permission_the_js_half_names_is_a_real_one() {
        let js = include_str!("../../lib/rpcscan.mjs");
        let rules = js
            .split("export const RPC_RULES")
            .nth(1)
            .expect("RPC_RULES must still be exported from rpcscan.mjs");
        let body = rules.split("};").next().expect("RPC_RULES literal");

        let mut seen = 0;
        for chunk in body.split("permission: \"").skip(1) {
            let id = chunk.split('"').next().expect("a closing quote");
            assert!(
                PERMISSION_NAMES.contains(&id),
                "bot/lib/rpcscan.mjs offers `[permissions] {id}`, which is not one of the \
                 {} ids the daemon knows ({}). An author told to declare it would get a \
                 permission the daemon treats as inert.",
                PERMISSION_NAMES.len(),
                PERMISSION_NAMES.join(", "),
            );
            seen += 1;
        }
        // A vacuity guard: a rename that emptied the table would otherwise pass.
        assert!(
            seen >= 6,
            "only {seen} permission id(s) found in RPC_RULES — the parse above has \
             stopped matching the file's shape, so this test is checking nothing"
        );
    }

    // ── the capability vocabulary, and the registry's two copies of it ──────
    //
    // The registry names `[capabilities]` keys in exactly two places, and
    // neither can import this crate: `schema/version-v1.json`'s capability
    // enum, which every version record is validated against, and the
    // capability half of `KNOWN_AUTHORITY` in `bot/lib/policy/constants.mjs`,
    // which the policy reads to describe a store card. Nothing compared either
    // with the daemon's list, and the cost of that was found the day the
    // daemon grew an eleventh key (`wakeword`, Astra 5cd994cc, AstraPlugins
    // 05b4c28): at a pin carrying it, this probe accepts a manifest that
    // declares it, the bot writes `"wakeword"` into the derived version
    // record, and `validateDerived` in bot/ingest.mjs runs that record past
    // tools/validate.mjs and this enum — so the author's correct listing is
    // refused E_DERIVED_LISTING_INVALID, whose remedy reads "A bug in this
    // registry, not in your plugin". Which is true, and is the only place the
    // bug would ever have been reported. And the policy files the key under
    // P_UNKNOWN_PERMISSION, telling the author a capability the daemon
    // grants is a permission nobody knows.
    //
    // Both directions are asserted. A key the registry knows and the daemon
    // does not is the `ui_panels` failure arriving through the catalogue: a
    // schema that admits a name the daemon refuses to parse.
    //
    // Here, in Rust, for the reason the permission test above gives: this is
    // where the vocabulary lives, at the commit `astra-plugins.pin` names, so
    // moving the pin is what makes this test see a new key. That is the order
    // recipe R4 needs — the pin first, alone, then the readers this fails on.

    /// The two registry copies, read as text and as JSON rather than restated.
    const VERSION_SCHEMA: &str = include_str!("../../../schema/version-v1.json");
    const POLICY_CONSTANTS_MJS: &str = include_str!("../../lib/policy/constants.mjs");

    /// `{a} - {b}` and `{b} - {a}`, sorted, for a message that names the key.
    fn both_ways<'a>(
        a: &std::collections::BTreeSet<&'a str>,
        b: &std::collections::BTreeSet<&'a str>,
    ) -> (Vec<&'a str>, Vec<&'a str>) {
        (a.difference(b).copied().collect(), b.difference(a).copied().collect())
    }

    #[test]
    fn the_registrys_two_capability_lists_are_the_daemons() {
        use std::collections::BTreeSet;
        let daemon: BTreeSet<&str> = CAPABILITY_NAMES.iter().copied().collect();

        // schema/version-v1.json: $.properties.capabilities.items.enum
        let schema: serde_json::Value =
            serde_json::from_str(VERSION_SCHEMA).expect("schema/version-v1.json parses");
        let enum_values = schema["properties"]["capabilities"]["items"]["enum"]
            .as_array()
            .expect(
                "schema/version-v1.json has no $.properties.capabilities.items.enum — the \
                 capability list moved, and this test must move with it rather than pass",
            );
        let schema_set: BTreeSet<&str> = enum_values
            .iter()
            .map(|v| v.as_str().expect("every capability in the enum is a string"))
            .collect();

        // bot/lib/policy/constants.mjs: KNOWN_AUTHORITY's `// [capabilities]`
        // half, which ends where its `// [permissions]` half begins.
        let known = POLICY_CONSTANTS_MJS
            .split("export const KNOWN_AUTHORITY = [")
            .nth(1)
            .and_then(|rest| rest.split("];").next())
            .expect("KNOWN_AUTHORITY must still be exported from bot/lib/policy/constants.mjs");
        // Both markers, or a broken read said as one. Without the second, the
        // permission half would be read as capabilities and the failure would
        // name seven "capabilities" the daemon has never had.
        let caps_half = known
            .split_once("// [capabilities]")
            .and_then(|(_, rest)| rest.split_once("// [permissions]"))
            .map(|(caps, _)| caps)
            .expect(
                "KNOWN_AUTHORITY no longer marks its halves with `// [capabilities]` and \
                 `// [permissions]`; this test reads the capability half by those markers, \
                 so put them back or re-point it",
            );
        let authority_set: BTreeSet<&str> =
            caps_half.split('"').skip(1).step_by(2).collect();

        // Vacuity guards, before any comparison: a parse that stopped matching
        // the files' shape would otherwise compare two empty sets and pass.
        assert!(daemon.len() >= 10, "the crate exports only {} capability names", daemon.len());
        assert!(
            schema_set.len() >= 10,
            "only {} capabilities parsed out of schema/version-v1.json — the read is broken",
            schema_set.len()
        );
        assert!(
            authority_set.len() >= 10,
            "only {} capabilities parsed out of KNOWN_AUTHORITY — the read is broken",
            authority_set.len()
        );

        let (unknown, missing) = both_ways(&schema_set, &daemon);
        assert!(
            unknown.is_empty() && missing.is_empty(),
            "schema/version-v1.json's capability enum is not the daemon's CAPABILITY_NAMES at \
             astra-plugins.pin's commit. Missing from the enum: {missing:?} — a listing \
             declaring one passes this probe and is then refused at ingest as \
             E_DERIVED_LISTING_INVALID, a registry bug reported to the author. In the enum \
             and not the daemon's: {unknown:?} — a name the daemon refuses to parse."
        );
        let (unknown, missing) = both_ways(&authority_set, &daemon);
        assert!(
            unknown.is_empty() && missing.is_empty(),
            "KNOWN_AUTHORITY's capability half (bot/lib/policy/constants.mjs) is not the \
             daemon's CAPABILITY_NAMES at astra-plugins.pin's commit. Missing: {missing:?} — \
             the policy reports each as P_UNKNOWN_PERMISSION, a capability filed as a \
             permission nobody knows. Not the daemon's: {unknown:?}."
        );
    }

    // ── `HOST_RPCS`, and the proto it is a copy of ──────────────────────────
    //
    // The test above pins `RPC_RULES`'s permission **ids** to the daemon's
    // vocabulary. Nothing pinned the **method names** beside them, and the
    // asymmetry was invisible precisely because the neighbouring literal was
    // held: `HOST_RPCS` appeared exactly twice in the whole registry — its
    // declaration at `bot/lib/rpcscan.mjs:49` and its one loop at `:297` — and
    // was compared with nothing at all.
    //
    // What that costs is not an error. It is silence. `scanHostRpcs` only ever
    // searches a bundle for names that are IN that array, so an eleventh host
    // RPC is never searched for: the author who copies a snippet, calls it and
    // ships a manifest that never declared the permission gets a clean scan, a
    // green listing, and a plugin that fails at run time on a user's machine
    // with a permission error nobody can debug from the store page — which is
    // the exact failure the scan exists to prevent. Nothing goes red, in this
    // repository or anywhere else, on the day the proto grows a method.
    //
    // These tests are here, in Rust, for the same reason the permission test
    // is: this is the one part of the bot that already has a clone of
    // AstraPlugins holding the commit `astra-plugins.pin` names, so
    // `plugin.proto` can be read at that commit rather than re-described.
    // `bot-tests.yml` and `ingest.yml` already run `cargo test` on this crate,
    // so the check has a workflow without one being added.

    /// `bot/lib/rpcscan.mjs`, read as text — the alternative is a fourth copy
    /// of the list, which is the thing being prevented.
    const RPCSCAN_MJS: &str = include_str!("../../lib/rpcscan.mjs");

    /// The file, relative to the AstraPlugins root.
    const PLUGIN_PROTO: &str = "proto/plugin.proto";

    /// `proto/plugin.proto` at the pin, and the pin — read by `pinned_file`
    /// below, the one reader hooks.yaml is read with too.
    ///
    /// Until 2026-09-22 this read `_deps/AstraPlugins/proto/plugin.proto` off
    /// disk. In CI that is the pinned commit's bytes, because `link-deps.sh
    /// --clone` checks the clone out at the pin. On a workstation it is usually
    /// a symlink to a sibling working copy on whatever branch somebody was last
    /// on, and there this test compared `HOST_RPCS` with that branch while the
    /// hooks.yaml tests in the same `cargo test` compared the neighbouring
    /// literals with the pin — and moving the pin changed nothing this test
    /// said.
    ///
    /// A missing pin, checkout, commit or file is COULD NOT ASK: a FAILURE and
    /// never a skip. A test that quietly passed because it could not find the
    /// thing it compares would be worse than no test: it would close this gap
    /// on paper.
    fn pinned_proto() -> (String, String) {
        pinned_file(
            PLUGIN_PROTO,
            "bot/lib/rpcscan.mjs's HOST_RPCS and AstraPlugins' proto/plugin.proto",
        )
    }

    /// The `rpc` method names inside one `service` block of a `.proto`.
    ///
    /// Scoped to the named service on purpose: `SubscribeEvents` is declared by
    /// `CoreService` and `ChatService` as well, so a whole-file search for a
    /// method name would answer "yes" for a name `PluginHostService` does not
    /// serve — wrong in the permissive direction, which is the direction that
    /// does not go red.
    ///
    /// Line comments are removed before the braces are counted, so a `{` in
    /// prose cannot move the end of the block.
    fn proto_service_rpcs(proto: &str, service: &str) -> Vec<String> {
        let uncommented: String = proto
            .lines()
            .map(|l| match l.find("//") {
                Some(i) => &l[..i],
                None => l,
            })
            .collect::<Vec<_>>()
            .join("\n");

        let needle = format!("service {service} {{");
        let start = uncommented
            .find(&needle)
            .unwrap_or_else(|| panic!("`{needle}` is not in proto/plugin.proto"))
            + needle.len();
        let rest = &uncommented[start..];

        let mut depth = 1usize;
        let mut end = rest.len();
        for (i, c) in rest.char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i;
                        break;
                    }
                }
                _ => {}
            }
        }

        rest[..end]
            .lines()
            .filter_map(|l| l.trim_start().strip_prefix("rpc "))
            .map(|r| {
                r.chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect::<String>()
            })
            .filter(|n| !n.is_empty())
            .collect()
    }

    /// The double-quoted strings of a JS array literal that begins at `opener`.
    fn js_string_list(js: &str, opener: &str) -> Vec<String> {
        let body = js
            .split(opener)
            .nth(1)
            .unwrap_or_else(|| panic!("`{opener}` is not in bot/lib/rpcscan.mjs"))
            .split(']')
            .next()
            .expect("a closing bracket");
        body.split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_string)
            .collect()
    }

    /// The keys of the `RPC_RULES` object literal.
    fn rpc_rules_keys(js: &str) -> Vec<String> {
        let body = js
            .split("export const RPC_RULES = {")
            .nth(1)
            .expect("RPC_RULES must still be exported from rpcscan.mjs")
            .split("\n};")
            .next()
            .expect("the RPC_RULES literal");
        body.lines()
            .filter_map(|l| l.trim().split_once(": {"))
            .map(|(k, _)| k.to_string())
            .filter(|k| !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric()))
            .collect()
    }

    fn set(v: &[String]) -> std::collections::BTreeSet<String> {
        v.iter().cloned().collect()
    }

    /// `HOST_RPCS` is `PluginHostService`, or the scan has a blind spot.
    #[test]
    fn the_host_rpc_list_is_the_protos_and_not_a_copy_of_it() {
        let (pin, proto) = pinned_proto();
        let in_proto = proto_service_rpcs(&proto, "PluginHostService");
        let in_js = js_string_list(RPCSCAN_MJS, "export const HOST_RPCS = [");

        // Vacuity guards, both directions. A parse that stopped matching either
        // file's shape would otherwise compare two empty sets and pass.
        assert!(
            in_proto.len() >= 8,
            "only {} rpc(s) parsed out of PluginHostService — the proto parse has \
             stopped matching the file, so this test is checking nothing",
            in_proto.len()
        );
        assert!(
            in_js.len() >= 8,
            "only {} name(s) parsed out of HOST_RPCS — the JS parse has stopped \
             matching rpcscan.mjs, so this test is checking nothing",
            in_js.len()
        );

        let p = set(&in_proto);
        let j = set(&in_js);
        assert_eq!(p.len(), in_proto.len(), "PluginHostService declares a duplicate rpc name");
        assert_eq!(j.len(), in_js.len(), "HOST_RPCS lists a name twice");

        let unsearched: Vec<_> = p.difference(&j).cloned().collect();
        assert!(
            unsearched.is_empty(),
            "PluginHostService in {PLUGIN_PROTO} at {pin} declares {unsearched:?}, which \
             bot/lib/rpcscan.mjs's HOST_RPCS does not list. `scanHostRpcs` only \
             searches a bundle for the names in that array, so this method is \
             never searched for at all: a plugin that calls it without declaring \
             the permission gets a clean scan, a green listing, and a permission \
             error at run time on the user's machine. Add it to HOST_RPCS, AND to \
             either RPC_RULES or ALWAYS_ALLOWED beside it — the next test says why \
             the array alone is not enough."
        );

        let stale: Vec<_> = j.difference(&p).cloned().collect();
        assert!(
            stale.is_empty(),
            "bot/lib/rpcscan.mjs's HOST_RPCS lists {stale:?}, which PluginHostService \
             in {PLUGIN_PROTO} at {pin} does not declare. The scan would refuse a listing, \
             or tell an author to buy a permission, over a string that names no call \
             the daemon serves."
        );
    }

    /// Adding the name is half the edit, and the other half fails silently.
    ///
    /// `isDeclared` at `bot/lib/rpcscan.mjs:270` opens `const rule =
    /// RPC_RULES[rpc]; if (!rule) return true;` — an rpc in `HOST_RPCS` with no
    /// rule and no `ALWAYS_ALLOWED` entry is treated as *already declared* by
    /// every manifest, so the loop at `:297` skips it for every bundle for ever.
    /// It does not throw and it does not warn. So the eleventh host RPC can be
    /// added to `HOST_RPCS` — passing the test above — and still be searched for
    /// in no plugin ever submitted.
    ///
    /// The disjointness half is the same failure mirrored: `ALWAYS_ALLOWED` is
    /// consulted first, so a rule written for a name that is also always-allowed
    /// is dead while reading exactly like a live gate.
    #[test]
    fn every_host_rpc_is_either_always_allowed_or_carries_a_rule() {
        let host = js_string_list(RPCSCAN_MJS, "export const HOST_RPCS = [");
        let free = js_string_list(RPCSCAN_MJS, "const ALWAYS_ALLOWED = new Set([");
        let ruled = rpc_rules_keys(RPCSCAN_MJS);

        assert!(host.len() >= 8, "HOST_RPCS parse is checking nothing");
        assert!(free.len() >= 3, "ALWAYS_ALLOWED parse is checking nothing");
        assert!(ruled.len() >= 5, "RPC_RULES key parse is checking nothing");

        let (h, f, r) = (set(&host), set(&free), set(&ruled));

        let ungoverned: Vec<_> = h.difference(&f).filter(|n| !r.contains(*n)).cloned().collect();
        assert!(
            ungoverned.is_empty(),
            "bot/lib/rpcscan.mjs lists {ungoverned:?} in HOST_RPCS with neither an \
             ALWAYS_ALLOWED entry nor an RPC_RULES row. `isDeclared` returns true for \
             an rpc it has no rule for, so the scan treats it as declared by every \
             manifest and never reports it — the name is in the array and the check is \
             off. Give it a permission row, or put it in ALWAYS_ALLOWED if the daemon \
             gates it on nothing."
        );

        let both: Vec<_> = f.intersection(&r).cloned().collect();
        assert!(
            both.is_empty(),
            "{both:?} are in both ALWAYS_ALLOWED and RPC_RULES. ALWAYS_ALLOWED is \
             consulted first, so the rule never runs: it reads as a gate and is dead."
        );

        let orphan_rules: Vec<_> = r.difference(&h).cloned().collect();
        assert!(
            orphan_rules.is_empty(),
            "RPC_RULES has a row for {orphan_rules:?}, which is not in HOST_RPCS. \
             The loop only visits HOST_RPCS, so the row is unreachable — a permission \
             the bot appears to enforce and never looks for."
        );

        let orphan_free: Vec<_> = f.difference(&h).cloned().collect();
        assert!(
            orphan_free.is_empty(),
            "ALWAYS_ALLOWED names {orphan_free:?}, which is not in HOST_RPCS — \
             an exemption from a scan that was never going to look."
        );
    }

    /// The three counts `rpcscan.mjs` states in prose about its own literals.
    ///
    /// Its header opens *"ten methods, four of which every plugin may always
    /// call … and six of which act on the user's session"*, and the
    /// declaration's own doc comment says *"The ten methods"*. That sentence is
    /// what a maintainer reads before deciding whether the array is complete,
    /// which makes it the one sentence that must not outlive its truth: a
    /// literal that grew and a comment that still says `ten` tells the next
    /// reader the list is finished.
    #[test]
    fn rpcscan_mjs_prose_still_counts_the_literals_it_describes() {
        const WORDS: [&str; 21] = [
            "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
            "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen",
            "eighteen", "nineteen", "twenty",
        ];
        let word = |n: usize| -> &str {
            WORDS.get(n).copied().unwrap_or_else(|| {
                panic!("{n} is off the end of WORDS — extend it rather than dropping the check")
            })
        };

        let host = word(js_string_list(RPCSCAN_MJS, "export const HOST_RPCS = [").len());
        let free = word(js_string_list(RPCSCAN_MJS, "const ALWAYS_ALLOWED = new Set([").len());
        let ruled = word(rpc_rules_keys(RPCSCAN_MJS).len());

        for phrase in [
            format!("{host} methods, {free} of"),
            format!("and {ruled} of"),
            format!("names all {host}"),
            format!("The {host} methods of `PluginHostService`"),
        ] {
            assert!(
                RPCSCAN_MJS.contains(&phrase),
                "bot/lib/rpcscan.mjs no longer says {phrase:?} anywhere, so one of its \
                 own sentences is now counting a literal that has changed size. The \
                 array is the thing a reader trusts that comment about."
            );
        }
    }

    // ── AstraPlugins, read at the pin ───────────────────────────────────────
    //
    // Every test here that reads a file of AstraPlugins — the proto above,
    // hooks.yaml below — reads it through `pinned_file`: at the commit
    // `astra-plugins.pin` names, out of git objects, never off the checkout's
    // working tree. `bot/tests/risk-tiers.test.mjs` made the same choice for
    // the same reason. In CI `link-deps.sh --clone` leaves `_deps/AstraPlugins`
    // at the pin, but on a workstation it is usually a symlink to a sibling
    // working copy on whatever branch somebody was last on, and a comparison
    // that answers differently on every machine is a comparison with a
    // floating branch. One reader, so two comparisons in one run cannot be
    // about two different commits — which, on such a workstation, they were
    // until the proto test moved onto it.
    //
    // What this does not reach is the manifest crate itself. Cargo compiles
    // the path dependency off `_deps/AstraPlugins`' disk, so on a workstation
    // `PERMISSION_NAMES` and every rule the manifest tests exercise are that
    // working copy's; only a clone checked out at the pin, as CI's is, makes
    // them the pin's.

    /// Where the pin is written, and the only place (B-T1.4).
    const PIN_FILE: &str = include_str!("../astra-plugins.pin");

    /// A comparison with AstraPlugins was not made. A failure, never a pass
    /// and never a skip: a cross-repository comparison that stepped aside
    /// quietly would close its gap on paper and nowhere else. `subject` names
    /// the two things that went uncompared, so the red says whose question
    /// was not asked.
    fn could_not_ask_about(subject: &str, why: impl std::fmt::Display) -> ! {
        panic!("COULD NOT ASK — {subject} were NOT compared by this run. {why}")
    }

    /// `ASTRA_PLUGINS_REF` from `astra-plugins.pin`: exactly one line, 40 hex.
    fn pinned_ref() -> Result<String, String> {
        let hits: Vec<&str> = PIN_FILE
            .lines()
            .filter_map(|l| l.strip_prefix("ASTRA_PLUGINS_REF="))
            .map(str::trim)
            .collect();
        match hits.as_slice() {
            [one] if one.len() == 40 && one.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) => {
                Ok(one.to_string())
            }
            [one] => Err(format!(
                "ASTRA_PLUGINS_REF in astra-plugins.pin is {one:?}, which is not a 40-hex commit"
            )),
            [] => Err("astra-plugins.pin has no ASTRA_PLUGINS_REF line, and AstraPlugins is read at \
                       the pin or not at all — master is a different question with a different answer"
                .to_string()),
            many => Err(format!(
                "astra-plugins.pin has {} ASTRA_PLUGINS_REF lines ({many:?}); the pin has to be one answer",
                many.len()
            )),
        }
    }

    fn git(dir: &std::path::Path, args: &[&str]) -> Result<String, String> {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .map_err(|e| format!("could not run git: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        String::from_utf8(out.stdout).map_err(|e| format!("git printed non-UTF-8: {e}"))
    }

    /// `rel`, a path from the AstraPlugins root, as the pinned commit has it —
    /// and that commit. When the pin, the checkout, the commit or the file is
    /// not there, COULD NOT ASK about `subject`.
    fn pinned_file(rel: &str, subject: &str) -> (String, String) {
        let pin = pinned_ref().unwrap_or_else(|e| could_not_ask_about(subject, e));
        let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let deps = here.join("_deps/AstraPlugins");
        let top = git(&deps, &["rev-parse", "--show-toplevel"]).unwrap_or_else(|e| {
            could_not_ask_about(
                subject,
                format!(
                    "{} is not an AstraPlugins checkout ({e}). Run `bot/manifest-probe/link-deps.sh` \
                     (with `--clone` and ASTRA_PLUGINS_REF set, as CI does).",
                    deps.display()
                ),
            )
        });
        // A `_deps/AstraPlugins` with no `.git` of its own resolves to THIS
        // repository, where the pinned commit does not exist. Said plainly,
        // because "unknown revision" would send the reader to AstraPlugins to
        // look for a commit that is sitting in front of them.
        if let Ok(ours) = git(here, &["rev-parse", "--show-toplevel"]) {
            if ours.trim() == top.trim() {
                could_not_ask_about(
                    subject,
                    format!(
                        "{} resolves to this repository ({}), not to an AstraPlugins checkout",
                        deps.display(),
                        top.trim()
                    ),
                );
            }
        }
        if let Err(e) = git(&deps, &["cat-file", "-e", &format!("{pin}^{{commit}}")]) {
            could_not_ask_about(
                subject,
                format!(
                    "{} has no commit {pin} ({e}) — fetch it (`git -C {} fetch origin`), or the pin \
                     names a commit on no reachable ref",
                    top.trim(),
                    top.trim()
                ),
            );
        }
        let text = git(&deps, &["cat-file", "-p", &format!("{pin}:{rel}")]).unwrap_or_else(|e| {
            could_not_ask_about(
                subject,
                format!(
                    "{pin} has no {rel} ({e}) — the file moved upstream, and this reader's path \
                     has to move with the pin"
                ),
            )
        });
        (pin, text)
    }

    // ── the two registers of host-RPC gating, held to each other ────────────
    //
    // Two files say, for each `PluginHostService` method, which `[permissions]`
    // key and which `[capabilities]` key go with it:
    //
    //   * `RPC_RULES` and `ALWAYS_ALLOWED` in `bot/lib/rpcscan.mjs` — the pair
    //     the scan DECIDES with. `isDeclared` accepts a row's permission or its
    //     capability, either one;
    //   * the `PluginHostService` rows of `AstraPlugins/spec/hooks.yaml` — the
    //     register the three SDKs, the generated docs, and parity's R6 (which
    //     holds its `permission` column to the daemon's `HOST_RPC_PERMISSIONS`)
    //     are held to.
    //
    // Nothing compared them. Row by row they agreed on `permission` six of six
    // and on `capability` five of six, and the one that differs was found by a
    // person reading both for another reason: `SetVariable` carries the legacy
    // `capability: "actions"` here, and hooks.yaml files it under `core`, which
    // is that file's word for "no capability gates this", not a capability
    // name. The next row to disagree would have been found the same way, by
    // accident, because a disagreement has no symptom in either repository. A
    // declaration this scan accepts and the daemon does not honour is a clean
    // scan, a green listing and a permission denial on the user's machine; one
    // it demands and hooks.yaml does not is an author told to declare the wrong
    // key. Both files stay green on their own the whole time.
    //
    // That cell was a case of the first kind, and it was decided on 2026-09-23
    // (astra-plugins-ops couplings entry 32): the arm was dropped from
    // rpcscan.mjs, so the two registers now agree on every cell and nothing is
    // excused. Its cost was measured before it was taken, with the real
    // inspectBundle, probe and scanHostRpcs over every artifact of every
    // committed record declaring `actions`: no error and no hold — only
    // non-blocking `W_HOST_RPC_IN_OPAQUE_FILE` notes, where a compiled binary
    // or a bundled client carries the method's name.
    //
    // hooks.yaml is read AT the pin by `pinned_file` above — out of git
    // objects, never off the checkout's working tree — the one reader the
    // proto test uses too.
    //
    // It is parsed by a port of `tools/parity/spec.py`, the dependency-free
    // reader AstraPlugins itself parses this file with. hooks.yaml declares
    // that subset in its own header — flat rows, no nesting, no multi-line
    // scalars — so that no reader needs a YAML library, and adding one to a
    // crate the ingest gate builds would buy a dependency to read a format
    // written so that nobody needs one. Anything outside the subset is
    // refused, not skipped, so a reshaped file is COULD NOT ASK rather than a
    // shorter list.

    /// The file, relative to the AstraPlugins root.
    const HOOKS_YAML: &str = "spec/hooks.yaml";

    /// What goes uncompared when this group cannot ask.
    const HOOKS_SUBJECT: &str = "bot/lib/rpcscan.mjs's host-RPC gates and AstraPlugins' spec/hooks.yaml";

    /// Floors, measured at AstraPlugins `5291f29` on 2026-09-22 before any
    /// mutation: hooks.yaml has ten `PluginHostService` rows, six of them gated
    /// on a permission that is not `none`, and rpcscan.mjs governs ten rpcs —
    /// four in `ALWAYS_ALLOWED`, six in `RPC_RULES`. Floors, not equalities, so
    /// an eleventh host rpc is an ordinary upstream act; what they stop is a
    /// reader that parsed nothing on both sides and compared two empty maps.
    const FLOOR_HOST_ROWS: usize = 10;
    const FLOOR_GATED_HOST_ROWS: usize = 6;
    const FLOOR_RPCSCAN_ALWAYS: usize = 4;
    const FLOOR_RPCSCAN_RULES: usize = 6;

    /// A row on which the two registers are ALLOWED to disagree, and why.
    ///
    /// Not a tolerance: a decision somebody owes, pinned to the exact two
    /// values it excuses. When either side moves — including the day the
    /// decision is made and the two agree — the entry stops matching a
    /// difference and `every_named_exception_is_still_a_difference` goes red
    /// until the entry is deleted. So resolving it forces its removal, and the
    /// list cannot outlive its reason. It excuses one column of one row; a
    /// difference in any other column or row is red.
    struct Exception {
        rpc: &'static str,
        field: &'static str,
        rpcscan: &'static str,
        hooks_yaml: &'static str,
        why: &'static str,
    }

    /// Empty, and that is the state to keep. Its one entry — SetVariable's
    /// `capability`, `"actions"` against `"core"` — went on 2026-09-23 with the
    /// arm it excused (couplings entry 32), in the commit that dropped the arm,
    /// as `every_named_exception_is_still_a_difference` demanded. With nothing
    /// here that test asks nothing; the machinery it guards is still proven on
    /// every run, on a synthesised exception, in
    /// `the_comparison_goes_red_on_the_committed_registers_mutated`.
    const EXCEPTIONS: &[Exception] = &[];

    /// This group's COULD NOT ASK — `could_not_ask_about`, naming this pair.
    fn could_not_ask(why: impl std::fmt::Display) -> ! {
        could_not_ask_about(HOOKS_SUBJECT, why)
    }

    /// `spec/hooks.yaml` at the pinned commit, and that commit.
    fn pinned_hooks_yaml() -> (String, String) {
        pinned_file(HOOKS_YAML, HOOKS_SUBJECT)
    }

    /// One flat row of `hooks:`.
    type Row = std::collections::BTreeMap<String, String>;

    /// One scalar of the subset, as `tools/parity/spec.py`'s `_scalar` reads it.
    /// Everything is kept as text; the columns compared here are all strings.
    fn hooks_scalar(raw: &str, n: usize) -> Result<String, String> {
        let raw = raw.trim();
        let b = raw.as_bytes();
        if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
            let body = &raw[1..raw.len() - 1];
            if body.contains(b[0] as char) {
                return Err(format!("line {n}: a nested quote inside a quoted scalar"));
            }
            return Ok(body.to_string());
        }
        if raw.contains('#') {
            return Err(format!("line {n}: `#` in a bare scalar is ambiguous — the subset says quote it"));
        }
        Ok(raw.to_string())
    }

    /// The `hooks:` rows of `spec/hooks.yaml`, by the file's declared subset.
    ///
    /// A line-for-line port of `parse` in AstraPlugins' `tools/parity/spec.py`,
    /// with the same refusals: an indented line outside `hooks:`, an item not
    /// indented two, a field not indented four, a field before the first `- `,
    /// a line with no `:`, a duplicate field in a row.
    fn parse_hooks_yaml(text: &str) -> Result<Vec<Row>, String> {
        let mut rows: Vec<Row> = Vec::new();
        let mut in_hooks = false;
        let mut current: Option<usize> = None;
        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            let stripped = line.trim();
            if stripped.is_empty() || stripped.starts_with('#') {
                continue;
            }
            let indent = line.len() - line.trim_start_matches(' ').len();
            if indent == 0 {
                current = None;
                in_hooks = stripped == "hooks:";
                if !in_hooks {
                    let (_, value) = stripped
                        .split_once(':')
                        .ok_or_else(|| format!("line {n}: expected `key: value`"))?;
                    hooks_scalar(value, n)?;
                }
                continue;
            }
            if !in_hooks {
                return Err(format!("line {n}: an indented line outside `hooks:`"));
            }
            let mut field = stripped;
            if let Some(rest) = stripped.strip_prefix("- ") {
                if indent != 2 {
                    return Err(format!("line {n}: a sequence item must be indented 2"));
                }
                rows.push(Row::new());
                current = Some(rows.len() - 1);
                field = rest.trim();
            } else if indent != 4 {
                return Err(format!("line {n}: a hook field must be indented 4"));
            }
            let at = current.ok_or_else(|| format!("line {n}: a field before the first `- `"))?;
            let (key, value) = field
                .split_once(':')
                .ok_or_else(|| format!("line {n}: expected `key: value`"))?;
            let key = key.trim().to_string();
            let value = hooks_scalar(value, n)?;
            if rows[at].insert(key.clone(), value).is_some() {
                return Err(format!("line {n}: duplicate field `{key}`"));
            }
        }
        Ok(rows)
    }

    /// What one register says gates one rpc. `none` is no permission and `core`
    /// no capability — hooks.yaml's two words, which rpcscan.mjs is read into.
    #[derive(Clone, Debug, PartialEq)]
    struct Gate {
        permission: String,
        capability: String,
    }

    type Gates = std::collections::BTreeMap<String, Gate>;

    /// Every `PluginHostService` row of hooks.yaml, as `rpc` → gate.
    ///
    /// `permission` and `capability` are required on a host row (spec.py
    /// enforces the first); a row without either is refused here rather than
    /// read as `none`, because reading an absent column as "ungated" is the
    /// permissive direction.
    fn hooks_yaml_host_gates(rows: &[Row]) -> Result<Gates, String> {
        let mut out = Gates::new();
        for row in rows.iter().filter(|r| r.get("service").map(String::as_str) == Some("PluginHostService")) {
            let rpc = row.get("rpc").ok_or("a PluginHostService row with no `rpc`")?;
            let column = |c: &str| {
                row.get(c)
                    .cloned()
                    .ok_or_else(|| format!("the PluginHostService row `{rpc}` has no `{c}`"))
            };
            let gate = Gate { permission: column("permission")?, capability: column("capability")? };
            if out.insert(rpc.clone(), gate).is_some() {
                return Err(format!("`{rpc}` has two PluginHostService rows"));
            }
        }
        Ok(out)
    }

    /// A double-quoted JS string literal's contents.
    fn js_quoted(v: &str) -> Option<String> {
        let v = v.trim();
        let body = v.strip_prefix('"')?.strip_suffix('"')?;
        (!body.contains('"')).then(|| body.to_string())
    }

    /// Every rpc rpcscan.mjs governs, as `rpc` → gate, and how many came from
    /// each literal.
    ///
    /// `ALWAYS_ALLOWED` reads as `none` / `core`. An `RPC_RULES` row with no
    /// `capability` — or `capability: null` — reads as `core`: `isDeclared`
    /// then has no capability arm for it, which is what hooks.yaml's `core`
    /// means, and what the scan's own hint text already handles. A row with no
    /// `permission` reads as a sentinel no hooks.yaml value can equal, because
    /// such a row is gated on a capability alone and hooks.yaml has no way to
    /// say that. Rows must be `Name: { key: value, … },` on one line, as all of
    /// them are; any other shape is refused rather than skipped, because a row
    /// this reader missed is a row nobody compared.
    fn rpcscan_gates(js: &str) -> Result<(Gates, usize, usize), String> {
        let mut out = Gates::new();
        let always = js_string_list(js, "const ALWAYS_ALLOWED = new Set([");
        for rpc in &always {
            let gate = Gate { permission: "none".into(), capability: "core".into() };
            if out.insert(rpc.clone(), gate).is_some() {
                return Err(format!("ALWAYS_ALLOWED lists `{rpc}` twice"));
            }
        }
        let body = js
            .split("export const RPC_RULES = {")
            .nth(1)
            .ok_or("`export const RPC_RULES = {` is not in bot/lib/rpcscan.mjs")?
            .split("\n};")
            .next()
            .ok_or("the RPC_RULES literal does not close with `};`")?;
        let mut rules = 0;
        for line in body.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with("//") {
                continue;
            }
            let shape = || {
                format!(
                    "RPC_RULES line {t:?} is not `Name: {{ key: value, … }},` on one line. The literal \
                     changed shape; teach this reader the new one rather than letting it skip the row"
                )
            };
            let (name, rest) = t.split_once(": {").ok_or_else(shape)?;
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric()) {
                return Err(shape());
            }
            let inner = rest.strip_suffix(',').unwrap_or(rest).trim_end().strip_suffix('}').ok_or_else(shape)?;
            let mut fields = std::collections::BTreeMap::new();
            for pair in inner.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                let (k, v) = pair.split_once(':').ok_or_else(shape)?;
                fields.insert(k.trim().to_string(), v.trim().to_string());
            }
            let quoted = |k: &str, v: &str| {
                js_quoted(v).ok_or_else(|| format!("RPC_RULES.{name}.{k} is {v}, not a double-quoted string"))
            };
            let permission = match fields.get("permission") {
                None => "<no permission arm>".to_string(),
                Some(v) => quoted("permission", v)?,
            };
            let capability = match fields.get("capability").map(String::as_str) {
                None | Some("null") | Some("undefined") => "core".to_string(),
                Some(v) => quoted("capability", v)?,
            };
            if out.insert(name.to_string(), Gate { permission, capability }).is_some() {
                return Err(format!("`{name}` is governed twice — ALWAYS_ALLOWED and RPC_RULES, or two rows"));
            }
            rules += 1;
        }
        Ok((out, always.len(), rules))
    }

    /// One column of one rpc on which the registers disagree.
    #[derive(Debug, PartialEq)]
    struct Difference {
        rpc: String,
        field: &'static str,
        rpcscan: String,
        hooks_yaml: String,
    }

    impl std::fmt::Display for Difference {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "{}: {} is {:?} in bot/lib/rpcscan.mjs and {:?} in spec/hooks.yaml",
                self.rpc, self.field, self.rpcscan, self.hooks_yaml
            )
        }
    }

    struct Comparison {
        only_rpcscan: Vec<String>,
        only_hooks_yaml: Vec<String>,
        compared: usize,
        differences: Vec<Difference>,
    }

    fn compare(ours: &Gates, theirs: &Gates) -> Comparison {
        let mut c = Comparison {
            only_rpcscan: ours.keys().filter(|k| !theirs.contains_key(*k)).cloned().collect(),
            only_hooks_yaml: theirs.keys().filter(|k| !ours.contains_key(*k)).cloned().collect(),
            compared: 0,
            differences: Vec::new(),
        };
        for (rpc, a) in ours {
            let Some(b) = theirs.get(rpc) else { continue };
            c.compared += 1;
            for (field, x, y) in [
                ("permission", &a.permission, &b.permission),
                ("capability", &a.capability, &b.capability),
            ] {
                if x != y {
                    c.differences.push(Difference {
                        rpc: rpc.clone(),
                        field,
                        rpcscan: x.clone(),
                        hooks_yaml: y.clone(),
                    });
                }
            }
        }
        c
    }

    /// Whether `exceptions` — `EXCEPTIONS`, or a synthesised list in the
    /// mutation proof — excuses exactly this difference.
    fn excused(exceptions: &[Exception], d: &Difference) -> bool {
        exceptions.iter().any(|e| {
            e.rpc == d.rpc && e.field == d.field && e.rpcscan == d.rpcscan && e.hooks_yaml == d.hooks_yaml
        })
    }

    /// Both registers, parsed, with every floor asserted before anything is
    /// compared — so the tests below cannot pass over two empty maps.
    fn both_registers() -> (String, Gates, Gates) {
        let (pin, yaml) = pinned_hooks_yaml();
        let rows = parse_hooks_yaml(&yaml).unwrap_or_else(|e| {
            could_not_ask(format!("{HOOKS_YAML} at {pin} is outside the subset it declares: {e}"))
        });
        let theirs = hooks_yaml_host_gates(&rows)
            .unwrap_or_else(|e| could_not_ask(format!("{HOOKS_YAML} at {pin}: {e}")));
        let (ours, always, rules) =
            rpcscan_gates(RPCSCAN_MJS).unwrap_or_else(|e| could_not_ask(format!("bot/lib/rpcscan.mjs: {e}")));

        let gated = theirs.values().filter(|g| g.permission != "none").count();
        assert!(
            theirs.len() >= FLOOR_HOST_ROWS && gated >= FLOOR_GATED_HOST_ROWS,
            "BROKEN SCAN — {HOOKS_YAML} at {pin} parsed as {} PluginHostService row(s), {gated} gated on a \
             permission; there were {FLOOR_HOST_ROWS} and {FLOOR_GATED_HOST_ROWS} at 5291f29. Either host rpcs \
             were removed upstream or this reader has stopped finding rows.",
            theirs.len()
        );
        assert!(
            always >= FLOOR_RPCSCAN_ALWAYS && rules >= FLOOR_RPCSCAN_RULES,
            "BROKEN SCAN — bot/lib/rpcscan.mjs parsed as {always} ALWAYS_ALLOWED and {rules} RPC_RULES \
             row(s); there were {FLOOR_RPCSCAN_ALWAYS} and {FLOOR_RPCSCAN_RULES} on 2026-09-22"
        );
        (pin, ours, theirs)
    }

    /// An rpc one register governs and the other has never heard of is the
    /// same silence one level up: whichever side is missing it, nothing
    /// compares its gate with anything.
    #[test]
    fn the_two_gating_registers_name_the_same_host_rpcs() {
        let (pin, ours, theirs) = both_registers();
        let c = compare(&ours, &theirs);
        assert!(
            c.only_rpcscan.is_empty(),
            "bot/lib/rpcscan.mjs governs {:?}, which has no PluginHostService row in {HOOKS_YAML} at {pin}. \
             The scan is deciding a gate for an rpc the register the SDKs and the daemon's table are held to \
             does not describe — a row there, or a name out of ALWAYS_ALLOWED / RPC_RULES here.",
            c.only_rpcscan
        );
        assert!(
            c.only_hooks_yaml.is_empty(),
            "{HOOKS_YAML} at {pin} has PluginHostService row(s) for {:?}, which bot/lib/rpcscan.mjs neither \
             lists in ALWAYS_ALLOWED nor gives an RPC_RULES row. `isDeclared` treats an rpc with no rule as \
             declared by everybody, so the scan asks nothing about it. Give it the row hooks.yaml gives it.",
            c.only_hooks_yaml
        );
    }

    /// Every rpc both registers govern, compared on both columns, and nothing
    /// excused but the rows `EXCEPTIONS` names with their reasons.
    #[test]
    fn the_two_gating_registers_agree_on_every_row_but_the_named_exceptions() {
        let (pin, ours, theirs) = both_registers();
        let c = compare(&ours, &theirs);
        assert!(
            c.compared >= FLOOR_HOST_ROWS,
            "only {} rpc(s) are in both registers, and there were {FLOOR_HOST_ROWS} — the membership test \
             says which",
            c.compared
        );
        let unexplained: Vec<String> =
            c.differences.iter().filter(|d| !excused(EXCEPTIONS, d)).map(|d| format!("    {d}")).collect();
        assert!(
            unexplained.is_empty(),
            "REGISTERS DIFFER — bot/lib/rpcscan.mjs and {HOOKS_YAML} at {pin} disagree about what gates:\n{}\n  \
             `core` is hooks.yaml's word for no capability, and `none` for no permission. Decide which \
             register is right — hooks.yaml's `permission` column is the one parity R6 holds to the daemon's \
             HOST_RPC_PERMISSIONS — and change that side; if it is hooks.yaml, the pin moves in its own \
             commit first. Adding an EXCEPTIONS entry to silence this is a policy decision about what the scan \
             passes, and needs a reason somebody with that authority wrote.",
            unexplained.join("\n")
        );
    }

    /// An exception that no longer excuses anything is a decision that was
    /// made, or a disagreement that changed shape — and either way the entry
    /// now reads as a reason for something that is not happening.
    #[test]
    fn every_named_exception_is_still_a_difference() {
        let (pin, ours, theirs) = both_registers();
        let stale = stale_exceptions(EXCEPTIONS, &compare(&ours, &theirs), &pin);
        assert!(stale.is_empty(), "{}", stale.join("\n"));
    }

    /// Every entry of `exceptions` that no longer excuses exactly the difference
    /// it names, as the sentence that says so. Empty is the only pass.
    fn stale_exceptions(exceptions: &[Exception], c: &Comparison, pin: &str) -> Vec<String> {
        let mut out = Vec::new();
        for e in exceptions {
            if !matches!(e.field, "permission" | "capability") || e.why.trim().is_empty() {
                out.push(format!(
                    "the EXCEPTIONS entry for {} names column {:?} or gives no reason; an exception is one \
                     column of one row, with its reason written down",
                    e.rpc, e.field
                ));
                continue;
            }
            match c.differences.iter().find(|d| d.rpc == e.rpc && d.field == e.field) {
                None => out.push(format!(
                    "STALE EXCEPTION — {rpc}'s {field} no longer differs between bot/lib/rpcscan.mjs and \
                     {HOOKS_YAML} at {pin}; EXCEPTIONS still excuses {a:?} against {b:?}. Whatever was being \
                     waited on has been decided. In the same commit, delete the entry, the sentence in \
                     rpcscan.mjs's RPC_RULES comment that points at it, and the rows of \
                     the_comparison_goes_red_on_the_committed_registers_mutated that edit that exception's \
                     literal (their anchor no longer exists, so that test is red too) — an exception that \
                     outlives its difference will excuse the next one that happens to take its place.",
                    rpc = e.rpc,
                    field = e.field,
                    a = e.rpcscan,
                    b = e.hooks_yaml,
                )),
                Some(d) if !excused(exceptions, d) => out.push(format!(
                    "STALE EXCEPTION — EXCEPTIONS excuses {rpc}'s {field} as {a:?} against {b:?}, and the \
                     difference is now {d}. That is a different disagreement, and the reason written for the \
                     first does not cover it.",
                    rpc = e.rpc,
                    field = e.field,
                    a = e.rpcscan,
                    b = e.hooks_yaml,
                )),
                Some(_) => {}
            }
        }
        out
    }

    /// The three comparisons above, watched going red on the committed
    /// material itself, so the proof is re-run on every `cargo test` rather
    /// than recorded once in a commit message. Each edit is anchored and must
    /// match exactly once, or this test fails before it proves anything.
    #[test]
    fn the_comparison_goes_red_on_the_committed_registers_mutated() {
        let (_, yaml) = pinned_hooks_yaml();
        let once = |text: &str, from: &str, to: &str| -> String {
            assert_eq!(text.matches(from).count(), 1, "mutation anchor {from:?} must occur exactly once");
            let out = text.replacen(from, to, 1);
            assert_ne!(out, text, "mutation {from:?} changed nothing");
            out
        };
        let run = |js: &str, yaml: &str| {
            let rows = parse_hooks_yaml(yaml).expect("a mutated hooks.yaml still parses");
            let theirs = hooks_yaml_host_gates(&rows).expect("host rows");
            let (ours, _, _) = rpcscan_gates(js).expect("rpcscan.mjs");
            compare(&ours, &theirs)
        };
        let unexplained_by = |exceptions: &[Exception], c: &Comparison| -> Vec<String> {
            c.differences.iter().filter(|d| !excused(exceptions, d)).map(|d| d.rpc.clone()).collect()
        };
        let unexplained = |c: &Comparison| unexplained_by(EXCEPTIONS, c);

        // The committed pair: nothing missing and nothing differing, so no
        // exception is needed — SetVariable's went with its arm on 2026-09-23
        // (couplings entry 32). Without this the rows below prove nothing.
        let base = run(RPCSCAN_MJS, &yaml);
        const BASE: &str = "the committed registers are not the committed pair this proof starts from; the \
                            three tests above say how — fix that first, then this";
        assert!(base.only_rpcscan.is_empty() && base.only_hooks_yaml.is_empty(), "{BASE}");
        assert_eq!(base.differences, Vec::<Difference>::new(), "{BASE}");

        // Another row's permission, flipped on each side in turn.
        let js = once(RPCSCAN_MJS, "permission: \"fire_trigger\"", "permission: \"push_to_ui\"");
        assert_eq!(unexplained(&run(&js, &yaml)), vec!["FireTrigger"]);
        let y = once(&yaml, "    permission: fire_trigger\n", "    permission: push_to_ui\n");
        assert_eq!(unexplained(&run(RPCSCAN_MJS, &y)), vec!["FireTrigger"]);

        // Another row's capability, on the other column.
        let js = once(RPCSCAN_MJS, "capability: \"event_handlers\"", "capability: \"client\"");
        assert_eq!(unexplained(&run(&js, &yaml)), vec!["SubscribeEvents"]);

        // An rpc on one side only, each side in turn.
        let js = once(
            RPCSCAN_MJS,
            "export const RPC_RULES = {\n",
            "export const RPC_RULES = {\n  GetWidget: { permission: \"push_to_ui\", blocking: false },\n",
        );
        assert_eq!(run(&js, &yaml).only_rpcscan, vec!["GetWidget"]);
        let y = once(
            &yaml,
            "\nhooks:\n",
            "\nhooks:\n  - rpc: GetWidget\n    service: PluginHostService\n    capability: core\n    permission: none\n",
        );
        assert_eq!(run(RPCSCAN_MJS, &y).only_hooks_yaml, vec!["GetWidget"]);

        // Decision 32 undone, on either side, is red: the legacy arm put back
        // into rpcscan.mjs, or hooks.yaml filing SetVariable under `actions`.
        // The yaml edit is anchored on the row, since `capability: core` is
        // several rows' value.
        const SET_VARIABLE_ROW: &str = "SetVariable: { permission: \"set_variable\", blocking: true },";
        const SET_VARIABLE_YAML: &str =
            "  - rpc: SetVariable\n    service: PluginHostService\n    direction: \"plugin->daemon\"\n    capability: core\n";
        let with_arm = |capability: &str| {
            once(
                RPCSCAN_MJS,
                SET_VARIABLE_ROW,
                &format!("SetVariable: {{ permission: \"set_variable\", capability: {capability}, blocking: true }},"),
            )
        };
        let armed = run(&with_arm("\"actions\""), &yaml);
        assert_eq!(unexplained(&armed), vec!["SetVariable"]);
        let y_actions = once(&yaml, SET_VARIABLE_YAML, &SET_VARIABLE_YAML.replace("capability: core", "capability: actions"));
        let filed = run(RPCSCAN_MJS, &y_actions);
        assert_eq!(unexplained(&filed), vec!["SetVariable"]);

        // The exception machinery, which an empty EXCEPTIONS no longer
        // exercises, proven on the entry it last held — synthesised here from
        // that entry, not committed. It excuses exactly the difference it
        // names, and is live there.
        let synthetic = [Exception {
            rpc: "SetVariable",
            field: "capability",
            rpcscan: "actions",
            hooks_yaml: "core",
            why: "synthesised by this proof from the entry deleted on 2026-09-23",
        }];
        assert_eq!(unexplained_by(&synthetic, &armed), Vec::<String>::new());
        assert!(stale_exceptions(&synthetic, &armed, "test").is_empty());
        // The difference gone makes it stale — on the committed pair, and with
        // the arm spelt `capability: null`, since both spellings of "no
        // capability arm" count.
        let nulled = run(&with_arm("null"), &yaml);
        for c in [&base, &nulled] {
            let stale = stale_exceptions(&synthetic, c, "test");
            assert!(
                stale.len() == 1 && stale[0].starts_with("STALE EXCEPTION — SetVariable's capability no longer differs"),
                "{stale:?}"
            );
        }
        // The same two values the other way round, and another wrong value,
        // are each a different disagreement the entry's reason does not cover:
        // unexplained, and the entry stale.
        for c in [&filed, &run(&with_arm("\"triggers\""), &yaml)] {
            assert_eq!(unexplained_by(&synthetic, c), vec!["SetVariable"]);
            let stale = stale_exceptions(&synthetic, c, "test");
            assert!(stale.len() == 1 && stale[0].contains("That is a different disagreement"), "{stale:?}");
        }
        // An entry with no reason, or naming a column that does not exist, is
        // refused whatever it would excuse.
        for bad in [Exception { why: " ", ..synthetic[0] }, Exception { field: "blocking", ..synthetic[0] }] {
            let stale = stale_exceptions(std::slice::from_ref(&bad), &armed, "test");
            assert!(stale.len() == 1 && stale[0].starts_with("the EXCEPTIONS entry for SetVariable"), "{stale:?}");
        }

        // The subset parser refuses rather than skips.
        assert!(parse_hooks_yaml("hooks:\n  - rpc: A\n      service: B\n").is_err());
        assert!(parse_hooks_yaml("hooks:\n  - rpc: A # comment\n").is_err());
        assert!(parse_hooks_yaml("hooks:\n  - rpc: A\n    rpc: B\n").is_err());
    }

    /// The response is the bot's whole view of the manifest. If it stops being
    /// serializable the bot sees nothing at all, so the shape is asserted rather
    /// than trusted.
    #[test]
    fn the_response_round_trips_as_json() {
        let out = probe(&req(GOOD));
        let text = serde_json::to_string(&out).expect("serializable");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["schema"], RESULT_SCHEMA);
        assert_eq!(v["ok"], true);
        assert_eq!(v["manifest"]["id"], "dice-roller");
        assert!(v["known_capabilities"].as_array().unwrap().contains(&"dom_access".into()));
    }

    /// `[plugin] target` came in with the pin bump to AstraPlugins bf8856c5. The
    /// probe has no rule of its own for it: the crate refuses a hand-added game
    /// or a malformed key, and the refusal reaches the author as the crate's
    /// sentence under the generic code. Held here so a pin move that silently
    /// stopped refusing (or started refusing a valid key) is red.
    #[test]
    fn a_plugin_target_is_judged_by_the_crate() {
        let with = |target: &str| probe(&req(&GOOD.replacen("[plugin]", &format!("[plugin]\ntarget = {target}"), 1)));
        assert!(with(r#"["3527290", "epic-fortnite", "gog-1207658930"]"#).ok);
        for bad in [r#"["local-0123456789abcdef"]"#, r#"["0620"]"#, r#"["620", "620"]"#] {
            let r = with(bad);
            assert!(!r.ok, "{bad}");
            assert!(r.findings.iter().any(|f| f.message.contains("plugin.target")), "{bad}: {:?}", r.findings);
        }
    }

    /// `native_widgets` came in with the pin bump to AstraPlugins 613df11. As with
    /// `[plugin] target`, the probe has no rule of its own: the crate accepts the
    /// capability with its `[[native_widgets]]` and refuses either without the
    /// other or a widget it cannot show. Held here so a pin move that stopped
    /// accepting the capability (the catalogue refusing a plugin the daemon
    /// runs) or stopped refusing a broken declaration is red.
    #[test]
    fn native_widgets_are_judged_by_the_crate() {
        const WIDGET: &str = "\n[[native_widgets]]\nid = \"timer\"\nname = \"Timer\"\nformats = [\"bar.m\", \"flyout\"]\n";
        let with = |cap: bool, widgets: &str| {
            let caps = if cap { "[capabilities]\nnative_widgets = true\n" } else { "[capabilities]\n" };
            probe(&req(&format!("{}{widgets}", GOOD.replacen("[capabilities]\n", caps, 1))))
        };
        let ok = with(true, WIDGET);
        assert!(ok.ok, "{:?}", ok.findings);
        let v: serde_json::Value = serde_json::from_str(&serde_json::to_string(&ok).unwrap()).unwrap();
        assert!(v["known_capabilities"].as_array().unwrap().contains(&"native_widgets".into()));
        for (cap, widgets, why) in [
            (true, "", "the capability without a widget"),
            (false, WIDGET, "a widget without the capability"),
            (true, &*WIDGET.replace(r#"["bar.m", "flyout"]"#, r#"["flyout"]"#), "flyout only"),
            (true, &*WIDGET.replace("timer", "Timer!"), "a bad id"),
        ] {
            assert!(!with(cap, widgets).ok, "{why}");
        }
    }

    /// `[tools.danger]` as the crate reads it (`PluginManifest::tool_danger`,
    /// Astra #377). A reviewer approves a version whose Low tools Astra will
    /// then run without asking, so the list the bot records must be exactly the
    /// list Astra reads. The probe holds no copy of the rule: this test pins the
    /// wire (sorted, unique, only `"low"`) and the crate's own tests pin the rule.
    #[test]
    fn the_authors_languages_are_read_whole_or_not_at_all() {
        let read = |line: &str| {
            let toml = GOOD.replace("license = \"MIT\"\n", &format!("license = \"MIT\"\n{line}\n"));
            let r = probe(&req(&toml));
            assert!(r.ok, "{line}: {:?}", codes(&r));
            r.manifest.expect("facts").languages
        };
        assert_eq!(read(r#"languages = ["ru", "en", "ru"]"#), ["en", "ru"]);
        for nothing in ["", "languages = []", r#"languages = "ru""#, r#"languages = ["ru", "English"]"#, r#"languages = ["ru", 7]"#] {
            assert!(read(nothing).is_empty(), "{nothing}");
        }
    }

    #[test]
    fn low_tools_are_read_by_astras_rule() {
        let low = |extra: &str| -> Vec<String> {
            let r = probe(&req(&format!("{GOOD}\n{extra}")));
            assert!(r.ok, "{:?}", r.findings);
            r.manifest.expect("facts").low_tools
        };
        // none
        assert!(low("").is_empty());
        assert!(low("[tools]\nother = 1\n").is_empty());
        // two lows, sorted, alongside a value that is not "low"
        assert_eq!(
            low("[tools.danger]\nroll = \"low\"\nwipe = \"high\"\nflip = \"low\"\n"),
            vec!["flip", "roll"]
        );
        // a value that is not exactly the string "low"
        assert!(low("[tools.danger]\nroll = \"Low\"\nflip = true\nwipe = [\"low\"]\n").is_empty());
        // an empty name, and one that is empty after trimming
        assert_eq!(low("[tools.danger]\n\"\" = \"low\"\n\"  \" = \"low\"\nroll = \"low\"\n"), vec!["roll"]);
        // a padded name is kept as written (the crate trims only to test emptiness)
        assert_eq!(low("[tools.danger]\n\" roll \" = \"low\"\n"), vec![" roll "]);
        // `tools` not a table, `tools.danger` not a table
        assert!(low("tools = \"low\"\n").is_empty());
        assert!(low("[tools]\ndanger = \"low\"\n").is_empty());
        // and the wire carries it
        let v = serde_json::to_value(probe(&req(&format!("{GOOD}\n[tools.danger]\nroll = \"low\"\n")))).unwrap();
        assert_eq!(v["manifest"]["low_tools"], serde_json::json!(["roll"]));
    }
}
