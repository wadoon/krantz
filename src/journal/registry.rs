//! Project registry: discover `PROJECT.md` entries under the journal root.
//!
//! Discovery scans the immediate subdirectories of the journal root. Only a
//! real directory containing a regular `PROJECT.md` is a project; its name is
//! the slug, and the front matter must repeat that slug. Project directories
//! may not be symlinks, `PROJECT.md` may not be a symlink, and the file is
//! size-capped. Any malformed project is fatal (§11: journal discovery
//! failures are fatal at startup); stray/fragile symlinks in the root are
//! skipped with a warning.
//!
//! The human notes body stays in [`Project::notes`]; the model only ever sees
//! [`ProjectSummary`].

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::config::Config;
use crate::paths::Paths;

/// What the classifier prompt sees of an enabled project (design §3).
///
/// Deliberately excludes [`Project::notes`], `keywords`, and `dir`: nothing
/// private or human-written reaches the model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectSummary {
    pub slug: String,
    pub name: String,
    pub description: String,
    pub aliases: Vec<String>,
}

/// One parsed project: registry fields plus the human-owned notes body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Project {
    /// Equals the project directory name and matches `[a-z0-9-]+`.
    pub slug: String,
    pub name: String,
    pub description: String,
    pub aliases: Vec<String>,
    pub keywords: Vec<String>,
    /// Disabled projects are discovered but excluded from [`JournalRegistry::summaries`].
    pub enabled: bool,
    /// The project directory (always a real directory, never a symlink).
    pub dir: PathBuf,
    /// Markdown after the `+++` front matter; human-owned, never sent to the model.
    pub notes: String,
}

/// Every project under one journal root, keyed by slug.
#[derive(Clone, Debug)]
pub struct JournalRegistry {
    /// The canonical journal root.
    pub root: PathBuf,
    pub projects: BTreeMap<String, Project>,
}

/// `+++`-delimited TOML front matter of `PROJECT.md` (design §2).
///
/// `aliases`, `keywords`, and `enabled` may be omitted; everything else is
/// required and unknown keys are errors.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrontMatter {
    slug: String,
    name: String,
    description: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default = "enabled_by_default")]
    enabled: bool,
}

fn enabled_by_default() -> bool {
    true
}

/// Largest accepted `PROJECT.md`. The file is human notes and registry
/// metadata; 64 KiB is far above any legitimate entry.
const MAX_PROJECT_MD_BYTES: u64 = 64 * 1024;

/// The enabled project summaries the classifier may choose from (design §3).
///
/// The journal being disabled means "no projects" and no filesystem access at
/// all. When it is enabled, a missing or malformed journal root is an error:
/// design §11 makes discovery failures fatal at startup, and silently
/// classifying without projects would hide a broken configuration.
pub fn classifier_projects(cfg: &Config, paths: &Paths) -> Result<Vec<ProjectSummary>> {
    if !cfg.journal.enabled {
        return Ok(Vec::new());
    }
    let root = paths.journal_root(&cfg.journal)?;
    Ok(JournalRegistry::discover(&root)?.summaries())
}

impl JournalRegistry {
    /// Discover every project directly under `root`.
    ///
    /// A missing or unreadable root and any malformed `PROJECT.md` are errors.
    /// A symlinked project directory is refused; a broken or non-directory
    /// symlink in the root is skipped with a warning; subdirectories without
    /// `PROJECT.md` are silently skipped.
    pub fn discover(root: &Path) -> Result<Self> {
        let canonical_root = root
            .canonicalize()
            .with_context(|| format!("reading journal root {}", root.display()))?;
        if !canonical_root.is_dir() {
            bail!(
                "journal root {} is not a directory",
                canonical_root.display()
            );
        }
        let mut registry = JournalRegistry {
            root: canonical_root.clone(),
            projects: BTreeMap::new(),
        };

        let mut dirs = Vec::new();
        let entries = fs::read_dir(&canonical_root)
            .with_context(|| format!("listing journal root {}", canonical_root.display()))?;
        for entry in entries {
            let entry = entry
                .with_context(|| format!("listing journal root {}", canonical_root.display()))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("reading file type of {}", path.display()))?;
            if file_type.is_symlink() {
                match path.canonicalize() {
                    // A symlinked project directory is never accepted, whether
                    // it escapes the root or not: its name would become the
                    // slug and the real directory could drift away.
                    Ok(target) if target.is_dir() => {
                        if !target.starts_with(&canonical_root) {
                            bail!(
                                "project directory {} is a symlink escaping the journal root {}",
                                path.display(),
                                canonical_root.display()
                            );
                        }
                        bail!(
                            "project directory {} is a symlink; project directories may not be symlinks",
                            path.display()
                        );
                    }
                    Ok(_) => log::warn!(
                        "skipping symlink {} in journal root: target is not a directory",
                        path.display()
                    ),
                    Err(err) => log::warn!(
                        "skipping unresolvable symlink {} in journal root: {err}",
                        path.display()
                    ),
                }
            } else if file_type.is_dir() {
                dirs.push(path);
            }
        }

        // read_dir order is unspecified; sort so the first reported error is
        // deterministic.
        dirs.sort();
        for dir in dirs {
            let Some(text) = read_project_md(&dir)? else {
                continue;
            };
            registry.insert(parse_project(&text, &dir)?)?;
        }
        Ok(registry)
    }

    /// The enabled projects the classifier may choose from, sorted by slug.
    pub fn summaries(&self) -> Vec<ProjectSummary> {
        self.projects
            .values()
            .filter(|project| project.enabled)
            .map(|project| ProjectSummary {
                slug: project.slug.clone(),
                name: project.name.clone(),
                description: project.description.clone(),
                aliases: project.aliases.clone(),
            })
            .collect()
    }

    /// Look up a project by slug, including disabled ones.
    pub fn get(&self, slug: &str) -> Option<&Project> {
        self.projects.get(slug)
    }

    /// Insert one project, refusing a slug that is already registered.
    fn insert(&mut self, project: Project) -> Result<()> {
        if let Some(existing) = self.projects.get(&project.slug) {
            bail!(
                "duplicate project slug {:?}: {} and {}",
                project.slug,
                existing.dir.display(),
                project.dir.display()
            );
        }
        self.projects.insert(project.slug.clone(), project);
        Ok(())
    }
}

/// Read `<dir>/PROJECT.md`, or `None` when it is missing or not a regular file.
///
/// `PROJECT.md` may not be a symlink (it is the project's trust anchor), and
/// its size is checked before reading so an oversized file is never buffered.
fn read_project_md(dir: &Path) -> Result<Option<String>> {
    let path = dir.join("PROJECT.md");
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("reading metadata of {}", path.display()));
        }
    };
    if metadata.file_type().is_symlink() {
        bail!("{}: PROJECT.md must not be a symlink", path.display());
    }
    if !metadata.is_file() {
        return Ok(None);
    }
    let size = metadata.len();
    if size > MAX_PROJECT_MD_BYTES {
        bail!(
            "{}: PROJECT.md is {size} bytes, above the {MAX_PROJECT_MD_BYTES}-byte limit",
            path.display()
        );
    }
    fs::read_to_string(&path)
        .map(Some)
        .with_context(|| format!("reading {}", path.display()))
}

/// Parse one `PROJECT.md` for the project directory `dir`.
///
/// The directory name is the only source of the slug; the front matter must
/// agree. Errors name `<dir>/PROJECT.md` and the offending field.
pub fn parse_project(text: &str, dir: &Path) -> Result<Project> {
    let path = dir.join("PROJECT.md");
    parse_project_at(text, dir).with_context(|| format!("parsing {}", path.display()))
}

fn parse_project_at(text: &str, dir: &Path) -> Result<Project> {
    let slug = dir
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("project directory {} has no UTF-8 name", dir.display()))?;
    if !is_valid_slug(slug) {
        bail!("project slug {slug:?} must match [a-z0-9-]+ and equal the directory name");
    }

    let (raw, notes) = split_front_matter(text)?;
    let front: FrontMatter =
        toml::from_str(&raw).with_context(|| format!("parsing TOML front matter for {slug:?}"))?;
    if front.slug != slug {
        bail!(
            "project slug {:?} in the front matter must equal the directory name {:?}",
            front.slug,
            slug
        );
    }

    Ok(Project {
        slug: slug.to_owned(),
        name: front.name,
        description: front.description,
        aliases: front.aliases,
        keywords: front.keywords,
        enabled: front.enabled,
        dir: dir.to_path_buf(),
        notes,
    })
}

/// Split a `+++`-delimited TOML front matter from the Markdown body.
fn split_front_matter(text: &str) -> Result<(String, String)> {
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("+++") {
        bail!("PROJECT.md must start with a `+++` TOML front matter block");
    }
    let mut raw = Vec::new();
    for line in lines.by_ref() {
        if line.trim() == "+++" {
            let notes = lines.collect::<Vec<_>>().join("\n");
            return Ok((raw.join("\n"), notes));
        }
        raw.push(line);
    }
    bail!("unterminated `+++` front matter: missing closing delimiter")
}

/// The only accepted slug shape: one or more of `[a-z0-9-]`.
fn is_valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    const KRANTZ: &str = r#"+++
slug = "krantz"
name = "Krantz"
description = "Mail triage agent."
aliases = ["mail agent"]
keywords = ["imap", "caldav"]
enabled = true
+++
# Krantz
Anything here is yours; Krantz only reads it.
"#;

    /// Write `text` as `<root>/<slug>/PROJECT.md` and return the directory.
    fn project_dir(root: &Path, slug: &str, text: &str) -> PathBuf {
        let dir = root.join(slug);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("PROJECT.md"), text).unwrap();
        dir
    }

    fn registry(root: &Path) -> JournalRegistry {
        JournalRegistry::discover(root).unwrap()
    }

    #[test]
    fn parses_one_project() {
        let tmp = TempDir::new().unwrap();
        let dir = project_dir(tmp.path(), "krantz", KRANTZ);
        let project = parse_project(KRANTZ, &dir).unwrap();
        assert_eq!(project.slug, "krantz");
        assert_eq!(project.name, "Krantz");
        assert_eq!(project.description, "Mail triage agent.");
        assert_eq!(project.aliases, vec!["mail agent".to_owned()]);
        assert_eq!(
            project.keywords,
            vec!["imap".to_owned(), "caldav".to_owned()]
        );
        assert!(project.enabled);
        assert_eq!(project.dir, dir);
        assert!(project.notes.contains("# Krantz"), "{:?}", project.notes);
        assert!(
            project.notes.contains("Anything here is yours"),
            "{:?}",
            project.notes
        );
        assert!(!project.notes.contains("slug ="), "front matter leaked");
    }

    #[test]
    fn discovery_is_limited_to_immediate_subdirectories() {
        let tmp = TempDir::new().unwrap();
        project_dir(tmp.path(), "krantz", KRANTZ);
        let nested = tmp.path().join("group").join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::write(
            nested.join("PROJECT.md"),
            KRANTZ.replace("slug = \"krantz\"", "slug = \"nested\""),
        )
        .unwrap();
        let registry = registry(tmp.path());
        let slugs: Vec<&str> = registry.projects.keys().map(String::as_str).collect();
        assert_eq!(slugs, vec!["krantz"]);
    }

    #[test]
    fn directory_without_project_md_is_not_a_project() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir(tmp.path().join("empty")).unwrap();
        fs::create_dir(tmp.path().join("notes")).unwrap();
        fs::write(tmp.path().join("notes").join("README.md"), "hi").unwrap();
        fs::write(tmp.path().join("PROJECT.md"), KRANTZ).unwrap();
        let registry = registry(tmp.path());
        assert!(registry.projects.is_empty());
        assert!(registry.summaries().is_empty());
        assert!(registry.get("empty").is_none());
    }

    #[test]
    fn slug_must_equal_the_directory_name() {
        let tmp = TempDir::new().unwrap();
        let dir = project_dir(
            tmp.path(),
            "krantz",
            &KRANTZ.replace("slug = \"krantz\"", "slug = \"mail\""),
        );
        let err = JournalRegistry::discover(tmp.path()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&dir.join("PROJECT.md").display().to_string()),
            "{msg}"
        );
        assert!(msg.contains("slug"), "{msg}");
    }

    #[test]
    fn rejects_unsafe_slugs() {
        let tmp = TempDir::new().unwrap();
        for name in ["Bad_Slug", "with space", "UPPER", ".hidden", "trailing_"] {
            let dir = tmp.path().join(name);
            let text = KRANTZ.replace("slug = \"krantz\"", &format!("slug = \"{name}\""));
            let err = parse_project(&text, &dir).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("[a-z0-9-]+"),
                "unexpected error for {name:?}: {msg}"
            );
        }
    }

    #[test]
    fn enabled_aliases_and_keywords_default() {
        let tmp = TempDir::new().unwrap();
        let text = "+++\nslug = \"krantz\"\nname = \"Krantz\"\ndescription = \"Mail triage agent.\"\n+++\n";
        let dir = project_dir(tmp.path(), "krantz", text);
        let project = parse_project(text, &dir).unwrap();
        assert!(project.enabled);
        assert!(project.aliases.is_empty());
        assert!(project.keywords.is_empty());
    }

    #[test]
    fn disabled_project_is_discovered_but_not_summarized() {
        let tmp = TempDir::new().unwrap();
        project_dir(
            tmp.path(),
            "krantz",
            &KRANTZ.replace("enabled = true", "enabled = false"),
        );
        project_dir(
            tmp.path(),
            "other",
            &KRANTZ.replace("slug = \"krantz\"", "slug = \"other\""),
        );
        let registry = registry(tmp.path());
        let krantz = registry.get("krantz").unwrap();
        assert!(!krantz.enabled);
        let summaries = registry.summaries();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].slug, "other");
    }

    #[test]
    fn summaries_are_sorted_by_slug() {
        let tmp = TempDir::new().unwrap();
        for slug in ["zulu", "alpha", "mike"] {
            project_dir(
                tmp.path(),
                slug,
                &KRANTZ.replace("slug = \"krantz\"", &format!("slug = \"{slug}\"")),
            );
        }
        let slugs: Vec<String> = registry(tmp.path())
            .summaries()
            .into_iter()
            .map(|s| s.slug)
            .collect();
        assert_eq!(slugs, vec!["alpha", "mike", "zulu"]);
    }

    #[test]
    fn duplicate_slugs_are_refused() {
        let mut registry = JournalRegistry {
            root: PathBuf::from("/journal"),
            projects: BTreeMap::new(),
        };
        let project = parse_project(KRANTZ, Path::new("/journal/krantz")).unwrap();
        registry.insert(project.clone()).unwrap();
        let err = registry.insert(project).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("duplicate"), "{msg}");
        assert!(msg.contains("krantz"), "{msg}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_project_dir_escaping_the_root_is_refused() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("journal");
        let outside = project_dir(tmp.path(), "outside", KRANTZ);
        fs::create_dir_all(&root).unwrap();
        let link = root.join("escape");
        symlink(&outside, &link).unwrap();

        let err = JournalRegistry::discover(&root).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("symlink"), "{msg}");
        assert!(msg.contains("escape"), "{msg}");
        assert!(msg.contains(&root.display().to_string()), "{msg}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_project_dir_inside_the_root_is_refused() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("journal");
        project_dir(&root, "krantz", KRANTZ);
        let link = root.join("alias");
        symlink(root.join("krantz"), &link).unwrap();

        let err = JournalRegistry::discover(&root).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("may not be symlinks"), "{msg}");
        assert!(msg.contains("alias"), "{msg}");
    }

    #[cfg(unix)]
    #[test]
    fn broken_and_unrelated_symlinks_are_skipped() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("journal");
        project_dir(&root, "krantz", KRANTZ);
        fs::write(root.join("README.md"), "not a project").unwrap();
        symlink(tmp.path().join("gone"), root.join("broken")).unwrap();
        symlink(root.join("README.md"), root.join("readme-link")).unwrap();

        let registry = registry(&root);
        let slugs: Vec<&str> = registry.projects.keys().map(String::as_str).collect();
        assert_eq!(slugs, vec!["krantz"]);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_project_md_is_refused() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("journal");
        let outside = project_dir(tmp.path(), "outside", KRANTZ);
        let dir = root.join("krantz");
        fs::create_dir_all(&dir).unwrap();
        symlink(outside.join("PROJECT.md"), dir.join("PROJECT.md")).unwrap();

        let err = JournalRegistry::discover(&root).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("PROJECT.md"), "{msg}");
        assert!(msg.contains("symlink"), "{msg}");
        assert!(msg.contains("krantz"), "{msg}");
    }

    #[test]
    fn oversized_project_md_is_refused() {
        let tmp = TempDir::new().unwrap();
        let notes = "x".repeat(70_000);
        let text = format!(
            "+++\nslug = \"krantz\"\nname = \"Krantz\"\ndescription = \"Mail triage agent.\"\n+++\n{notes}\n"
        );
        let dir = project_dir(tmp.path(), "krantz", &text);

        let err = JournalRegistry::discover(tmp.path()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&dir.join("PROJECT.md").display().to_string()),
            "{msg}"
        );
        assert!(msg.contains("65536"), "{msg}");
        assert!(msg.contains("limit"), "{msg}");
    }

    #[test]
    fn malformed_front_matter_names_the_path_and_field() {
        let tmp = TempDir::new().unwrap();
        project_dir(tmp.path(), "krantz", "+++\nslug = \"krantz\"\n+++\nbody\n");
        let err = JournalRegistry::discover(tmp.path()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("PROJECT.md"), "{msg}");
        assert!(msg.contains("name"), "{msg}");
    }

    #[test]
    fn unknown_front_matter_field_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let text = KRANTZ.replace("enabled = true", "enabled = true\nmood = \"sunny\"");
        project_dir(tmp.path(), "krantz", &text);
        let err = JournalRegistry::discover(tmp.path()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("mood"), "{msg}");
    }

    #[test]
    fn project_must_start_with_front_matter() {
        let err = parse_project("# Krantz\n", Path::new("/journal/krantz")).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("front matter"), "{msg}");
    }

    #[test]
    fn unterminated_front_matter_is_rejected() {
        let text = "+++\nslug = \"krantz\"\nname = \"Krantz\"\n";
        let err = parse_project(text, Path::new("/journal/krantz")).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("unterminated"), "{msg}");
    }

    #[test]
    fn discover_rejects_a_missing_root() {
        let tmp = TempDir::new().unwrap();
        let err = JournalRegistry::discover(&tmp.path().join("gone")).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("journal root"), "{msg}");
        assert!(msg.contains("gone"), "{msg}");
    }

    // --- classifier project list (design §3) ---

    const MINIMAL_CONFIG: &str = r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "warn"
log_message_bodies = false

[llm]
base_url = "http://127.0.0.1:9/v1"
model = "test"
max_input_chars = 6000
max_response_bytes = 65536
temperature = 0.0
fallback_models = []
send_body = true

[notify]
backend = "none"

[limits]
"#;

    fn config(enabled: bool) -> Config {
        let mut cfg = Config::parse(MINIMAL_CONFIG).unwrap();
        cfg.journal.enabled = enabled;
        cfg
    }

    #[test]
    fn classifier_projects_are_empty_when_the_journal_is_disabled() {
        let tmp = TempDir::new().unwrap();
        let paths = Paths::under(tmp.path());
        // The journal root does not exist: a disabled journal must not look.
        let projects = classifier_projects(&config(false), &paths).unwrap();
        assert!(projects.is_empty());
    }

    #[test]
    fn classifier_projects_are_the_enabled_summaries() {
        let tmp = TempDir::new().unwrap();
        let paths = Paths::under(tmp.path());
        let cfg = config(true);
        let root = paths.journal_root(&cfg.journal).unwrap();
        project_dir(&root, "krantz", KRANTZ);
        project_dir(
            &root,
            "off",
            &KRANTZ
                .replace("slug = \"krantz\"", "slug = \"off\"")
                .replace("enabled = true", "enabled = false"),
        );

        let projects = classifier_projects(&cfg, &paths).unwrap();
        assert_eq!(projects.len(), 1, "disabled projects are not offered");
        assert_eq!(projects[0].slug, "krantz");
        assert_eq!(projects[0].name, "Krantz");
        assert_eq!(projects[0].description, "Mail triage agent.");
        assert_eq!(projects[0].aliases, vec!["mail agent".to_owned()]);
    }

    #[test]
    fn an_enabled_journal_with_a_missing_root_is_an_error() {
        let tmp = TempDir::new().unwrap();
        let paths = Paths::under(tmp.path());
        let err = classifier_projects(&config(true), &paths).unwrap_err();
        assert!(format!("{err:#}").contains("journal root"), "{err:#}");
    }
}
