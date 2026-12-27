use crate::key::Key;
use crate::pbo::{self, Digest, Layout};
use crate::source::{self, Rules};
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Job {
    pub folder: PathBuf,
    pub out: PathBuf,
    pub prefix: Option<String>,
}

#[derive(Default, Serialize)]
pub struct Report {
    pbo: String,
    status: &'static str,
    files: usize,
    bytes: u64,
    left_out: Vec<String>,
    pub error: Option<String>,
}

impl Report {
    fn new(status: &'static str, layout: &Layout) -> Report {
        Report { status, files: layout.entries.len(), bytes: layout.file_size(), ..Report::default() }
    }

    pub fn print(&self) {
        match &self.error {
            Some(e) => eprintln!("FAILED     {}: {e}", self.pbo),
            None => println!("{:<10} {}  {} files, {:.2} MB", self.status, self.pbo, self.files, self.bytes as f64 / 1048576.0),
        }
        if !self.left_out.is_empty() {
            println!("           left out: {}", self.left_out.join(", "));
        }
    }
}

pub fn report(pbo: &Path, result: Result<Report, String>) -> Report {
    let report = result.unwrap_or_else(|e| Report { status: "failed", error: Some(e), ..Report::default() });
    Report { pbo: pbo.display().to_string(), ..report }
}

pub fn each<T: Sync>(items: &[T], work: impl Fn(&T) -> Report + Sync) -> Vec<Report> {
    let (next, done) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(items.len());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some((i, item)) = Some(next.fetch_add(1, Ordering::Relaxed)).and_then(|i| Some((i, items.get(i)?))) {
                    let report = work(item);
                    done.lock().unwrap().push((i, report));
                }
            });
        }
    });
    let mut done = done.into_inner().unwrap();
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, report)| report).collect()
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn replace<T>(path: &Path, write: impl FnOnce(&mut BufWriter<File>) -> Result<T, String>) -> Result<T, String> {
    let temporary = beside(path, ".tmp");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0);
    let cannot_write = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    let mut out = BufWriter::with_capacity(1 << 20, options.open(&temporary).map_err(cannot_write)?);
    let written = write(&mut out).and_then(|value| {
        let file = out.into_inner().map_err(|e| cannot_write(e.into_error()))?;
        file.sync_all().map_err(cannot_write)?;
        drop(file);
        fs::rename(&temporary, path).map_err(cannot_write)?;
        Ok(value)
    });
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

fn trailer(path: &Path) -> std::io::Result<[u8; 20]> {
    let mut file = File::open(path)?;
    let mut end = [0; 20];
    file.seek(SeekFrom::End(-20))?;
    file.read_exact(&mut end)?;
    Ok(end)
}

fn write_signature(pbo: &Path, key: &Key, layout: &Layout, digest: &Digest) -> Result<bool, String> {
    let bisign = key.sign(&layout.signed_hashes(digest))?;
    let path = beside(pbo, &format!(".{}.bisign", key.authority));
    if fs::read(&path).is_ok_and(|old| old == bisign) {
        return Ok(false);
    }
    replace(&path, |out| out.write_all(&bisign).map_err(|e| e.to_string()))?;
    Ok(true)
}

fn remove_signatures(pbo: &Path) -> Result<(), String> {
    let cannot_remove = |e| format!("cannot remove the old signatures of {}: {e}", pbo.display());
    let start = format!("{}.", pbo.file_name().unwrap_or_default().to_string_lossy().to_lowercase());
    let folder = pbo.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    for item in fs::read_dir(folder).map_err(cannot_remove)? {
        let path = item.map_err(cannot_remove)?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        if name.starts_with(&start) && name.ends_with(".bisign") {
            fs::remove_file(path).map_err(cannot_remove)?;
        }
    }
    Ok(())
}

pub fn pack(job: &Job, key: Option<&Key>, rules: &Rules) -> Result<Report, String> {
    let source = source::collect(&job.folder, job.prefix.as_deref(), rules)?;
    let entries = source.files.iter().map(|f| (f.name.clone().into_bytes(), f.size)).collect();
    let layout = Layout::new(&source.prefix, entries)?;
    let data = |i: usize| source.files[i].read();
    let finish = |status, digest: &Digest| {
        let signed = key.map(|key| write_signature(&job.out, key, &layout, digest)).transpose()?.unwrap_or(false);
        let status = if signed && status == "unchanged" { "signed" } else { status };
        Ok(Report { left_out: source.left_out.clone(), ..Report::new(status, &layout) })
    };
    if fs::metadata(&job.out).is_ok_and(|m| m.len() == layout.file_size()) {
        let digest = layout.digest(data, &mut std::io::sink())?;
        if trailer(&job.out).is_ok_and(|old| old == digest.trailer) {
            return finish("unchanged", &digest);
        }
    }
    if let Some(folder) = job.out.parent() {
        fs::create_dir_all(folder).map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
    }
    let digest = replace(&job.out, |out| layout.digest(data, out))?;
    remove_signatures(&job.out)?;
    finish("packed", &digest)
}

fn read(pbo: &Path) -> Result<(Layout, Digest), String> {
    let file = File::open(pbo).map_err(|e| format!("cannot open: {e}"))?;
    pbo::check(&mut BufReader::with_capacity(1 << 20, file))
}

pub fn sign(pbo: &Path, key: &Key) -> Result<Report, String> {
    let (layout, digest) = read(pbo)?;
    let signed = write_signature(pbo, key, &layout, &digest)?;
    Ok(Report::new(if signed { "signed" } else { "unchanged" }, &layout))
}

pub fn verify(pbo: &Path, key: &Key) -> Result<Report, String> {
    let (layout, digest) = read(pbo)?;
    let path = beside(pbo, &format!(".{}.bisign", key.authority));
    let bisign = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    key.verify(&layout.signed_hashes(&digest), &bisign)?;
    Ok(Report::new("valid", &layout))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::tests::{defaults, folder};

    #[test]
    fn packs_signs_skips_and_repairs() {
        let (private, public) = crate::key::tests::key_pair("test");
        let root = folder(
            "build",
            &[
                ("mod/config.cpp", b"class CfgPatches{};"),
                ("mod/a.c", b"class A{}"),
                ("t.biprivatekey", &private),
                ("t.bikey", &public),
            ],
        );
        let key = Key::load(&root.join("t.biprivatekey")).unwrap();
        let job = Job { folder: root.join("mod"), out: root.join("addons/m.pbo"), prefix: Some("m".into()) };
        let status = || pack(&job, Some(&key), &defaults()).unwrap().status;
        let (old, bisign) = (root.join("addons/m.pbo.old.bisign"), root.join("addons/m.pbo.test.bisign"));
        assert_eq!(status(), "packed");
        assert_eq!(status(), "unchanged");
        fs::write(root.join("mod/a.c"), b"class A{}").unwrap();
        assert_eq!(status(), "unchanged");
        fs::write(&bisign, b"stale").unwrap();
        assert_eq!(status(), "signed");
        fs::write(&old, b"stale").unwrap();
        fs::write(root.join("mod/a.c"), b"class B{}").unwrap();
        assert_eq!(status(), "packed");
        assert!(!old.exists());
        let public = Key::load(&root.join("t.bikey")).unwrap();
        assert!(verify(&job.out, &public).is_ok());
        assert_eq!(fs::read_dir(root.join("addons")).unwrap().count(), 2);

        let before = fs::read(&job.out).unwrap();
        fs::write(root.join("mod/m.p3d"), b"MLOD").unwrap();
        assert!(pack(&job, Some(&key), &defaults()).is_err());
        assert_eq!(fs::read(&job.out).unwrap(), before);
        assert!(replace(&job.out, |out| out.write_all(b"half").map_err(|e| e.to_string()).and(Err::<(), _>("cut".into()))).is_err());
        assert_eq!(fs::read(&job.out).unwrap(), before);
        assert_eq!(fs::read_dir(root.join("addons")).unwrap().count(), 2);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reports_keep_the_order_of_the_items() {
        let items: Vec<usize> = (0..50).collect();
        let reports = each(&items, |i| Report { files: *i, ..Report::default() });
        assert_eq!(reports.iter().map(|r| r.files).collect::<Vec<_>>(), items);
    }
}
