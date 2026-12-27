use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const ALLOWED: &str = "c,cpp,h,hpp,layout,imageset,styles,csv,xml,json,paa,edds,p3d,rvmat,ogg,wss,rtm,anm,agr,agf,asi,ast,asy,ae,aw,ragdoll,emat,ptc,bisurf,fnt,fsdf,wrp,nm,txt";
const PREFIX_FILE: &str = "$PBOPREFIX$";
const BOM: &[u8] = b"\xef\xbb\xbf";

pub struct Rules {
    pub allowed: Vec<String>,
    pub skipped_folders: Vec<String>,
}

pub fn list(text: &str) -> Vec<String> {
    text.split(',').map(|s| s.trim().trim_start_matches('.').to_lowercase()).filter(|s| !s.is_empty()).collect()
}

pub struct Entry {
    pub name: String,
    pub size: usize,
    path: PathBuf,
    bom: usize,
}

impl Entry {
    pub fn read(&self) -> Result<Vec<u8>, String> {
        let mut bytes = fs::read(&self.path).map_err(|e| format!("cannot read {}: {e}", self.path.display()))?;
        bytes.drain(..self.bom.min(bytes.len()));
        Ok(bytes)
    }
}

pub struct Source {
    pub prefix: String,
    pub files: Vec<Entry>,
    pub left_out: Vec<String>,
}

fn walk(folder: &Path, below: &str, rules: &Rules, source: &mut Source) -> Result<(), String> {
    let cannot_read = |e| format!("cannot read {}: {e}", folder.display());
    for item in fs::read_dir(folder).map_err(cannot_read)? {
        let path = item.map_err(cannot_read)?.path();
        let name = path.file_name().and_then(|n| n.to_str()).ok_or(format!("unreadable name: {}", path.display()))?;
        if name.starts_with(['_', '.']) || name.eq_ignore_ascii_case(PREFIX_FILE) {
            continue;
        }
        let meta = fs::metadata(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let relative = format!("{below}{name}");
        if meta.is_dir() {
            let inside = format!("{relative}\\");
            if rules.skipped_folders.contains(&name.to_lowercase()) {
                source.left_out.push(inside);
            } else {
                walk(&path, &inside, rules, source)?;
            }
        } else if rules.allowed.contains(&extension(name)) {
            source.files.push(Entry { name: relative, size: meta.len() as usize, path, bom: 0 });
        } else {
            source.left_out.push(relative);
        }
    }
    Ok(())
}

fn extension(name: &str) -> String {
    name.rsplit_once('.').map(|(_, x)| x.to_lowercase()).unwrap_or_default()
}

fn start(path: &Path) -> Result<Vec<u8>, String> {
    let mut start = Vec::new();
    let read = fs::File::open(path).and_then(|f| f.take(4).read_to_end(&mut start));
    read.map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(start)
}

fn check(entry: &mut Entry) -> Result<Option<&'static str>, String> {
    let file = entry.name.rsplit('\\').next().unwrap_or_default().to_lowercase();
    let extension = extension(&file);
    if extension == "biprivatekey" {
        return Ok(Some("a private key must never be in a PBO"));
    }
    if extension == "p3d" && start(&entry.path)? != b"ODOL" {
        return Ok(Some("model is not binarized (ODOL)"));
    }
    if file == "config.cpp" {
        let start = start(&entry.path)?;
        if start == b"\0raP" {
            return Ok(Some("it is a binarized config, name it config.bin or use the text one"));
        }
        if start.starts_with(BOM) {
            entry.bom = BOM.len();
            entry.size -= BOM.len();
        }
    }
    Ok(None)
}

fn clean_prefix(text: &str) -> Result<String, String> {
    let prefix = text.trim_start_matches('\u{feff}').trim().replace('/', "\\");
    let prefix = prefix.trim_matches('\\');
    if prefix.is_empty() || prefix.contains(|c: char| c.is_control() || "=:*?\"<>|".contains(c)) {
        return Err(format!("the prefix {prefix:?} is not valid: it must be one line such as MyMod\\Scripts"));
    }
    Ok(prefix.into())
}

pub fn collect(folder: &Path, prefix: Option<&str>, rules: &Rules) -> Result<Source, String> {
    if !folder.is_dir() {
        return Err(format!("{} is not a folder", folder.display()));
    }
    let prefix = match prefix {
        Some(text) => clean_prefix(text)?,
        None => {
            let path = folder.join(PREFIX_FILE);
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("no prefix: cannot read {} ({e}); create it or use --prefix", path.display()))?;
            clean_prefix(&text)?
        }
    };
    let mut source = Source { prefix, files: Vec::new(), left_out: Vec::new() };
    walk(folder, "", rules, &mut source)?;
    source.files.sort_by_cached_key(|entry| entry.name.to_lowercase());
    source.left_out.sort();
    let mut problems = Vec::new();
    for bin in &source.left_out {
        let path = folder.join(bin);
        let is_config = path.file_name().is_some_and(|name| name.eq_ignore_ascii_case("config.bin"));
        if is_config && !path.with_file_name("config.cpp").exists() {
            problems.push(format!("{bin}: there is no config.cpp next to it; add it, or let config.bin in with --allow"));
        }
    }
    for entry in &mut source.files {
        if let Some(why) = check(entry)? {
            problems.push(format!("{}: {why}", entry.name));
        }
    }
    if problems.is_empty() && source.files.is_empty() {
        problems.push("there are no files to pack".into());
    }
    if problems.is_empty() { Ok(source) } else { Err(format!("cannot pack {}:\n  {}", folder.display(), problems.join("\n  "))) }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn folder(name: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("dzpbo_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (file, data) in files {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, data).unwrap();
        }
        root
    }

    pub fn defaults() -> Rules {
        Rules { allowed: list(ALLOWED), skipped_folders: list("docs, drafts") }
    }

    #[test]
    fn packs_only_what_the_game_uses() {
        let root = folder(
            "rules",
            &[
                ("$PBOPREFIX$", b"\xef\xbb\xbfmy/mod\\\r\n"),
                ("config.cpp", b"\xef\xbb\xbfclass CfgPatches{};"),
                ("Scripts/4_World/B.C", b"class B{}"),
                ("scripts/a.c", b"class A{}"),
                ("data/m.p3d", b"ODOL...."),
                ("config.bin", b"\0raP"),
                ("README.md", b"x"),
                ("notes/x.png", b"x"),
                ("_src/a.c", b"x"),
                (".git/a.txt", b"x"),
                (".vscode/a.json", b"x"),
                ("data/Docs/a.txt", b"x"),
                ("drafts/graph.json", b"x"),
                ("data/_old.c", b"x"),
            ],
        );
        let source = collect(&root, None, &defaults()).unwrap();
        assert_eq!(source.prefix, "my\\mod");
        let names: Vec<_> = source.files.iter().map(|f| f.name.to_lowercase()).collect();
        assert_eq!(names, ["config.cpp", "data\\m.p3d", "scripts\\4_world\\b.c", "scripts\\a.c"]);
        assert_eq!(source.files[0].read().unwrap(), b"class CfgPatches{};");
        assert_eq!(source.files[0].size, 19);
        assert_eq!(source.left_out, ["README.md", "config.bin", "data\\Docs\\", "drafts\\", "notes\\x.png"]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn forbidden_files_and_bad_prefixes_fail() {
        let root = folder("forbidden", &[("m.p3d", b"MLOD"), ("config.cpp", b"\0raP"), ("config.bin", b"x"), ("k.biprivatekey", b"x")]);
        assert!(collect(&root, None, &defaults()).err().unwrap().contains("no prefix"));
        let rules = Rules { allowed: list(".p3d, .cpp,biprivatekey"), skipped_folders: vec![] };
        let error = collect(&root, Some("x"), &rules).err().unwrap();
        for name in ["m.p3d", "config.cpp", "config.bin", "k.biprivatekey"] {
            assert!(error.contains(name), "{error}");
        }
        fs::remove_file(root.join("m.p3d")).unwrap();
        fs::remove_file(root.join("config.cpp")).unwrap();
        fs::remove_file(root.join("k.biprivatekey")).unwrap();
        let rules = Rules { allowed: list("bin"), skipped_folders: vec![] };
        assert_eq!(collect(&root, Some("x"), &rules).unwrap().files[0].name, "config.bin");
        for bad in ["", " \\ ", "prefix=a", "a\nb"] {
            assert!(collect(&root, Some(bad), &rules).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }
}
