mod build;
mod key;
mod pbo;
mod source;

use build::{Job, Report};
use key::Key;
use source::Rules;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const HELP: &str = "dzpbo: packs, signs and verifies DayZ PBO files

  dzpbo pack <folder> <out.pbo>                    packs one folder
  dzpbo build <out folder> [<name>=]<folder>...    packs several folders in parallel
  dzpbo sign <pbo...> --key <file.biprivatekey>    writes the version 3 .bisign next to each PBO
  dzpbo verify <pbo...> --key <file.bikey>         checks the SHA1 trailer and the signature

  --json              prints {ok, results} for other tools

PACK AND BUILD
  --key <file>        also signs
  --prefix <text>     pack only; default: the $PBOPREFIX$ file of the folder
  --allow <list>      extensions that go in, replaces the default
  --skip <list>       folder names that stay out, such as docs,tools
  A PBO whose content did not change is not written again.
  Names that start with _ or . always stay out.

EXIT CODES  0 all good, 1 some PBO failed, 2 wrong use";

fn option(args: &mut Vec<String>, name: &str) -> Result<Option<String>, String> {
    let Some(at) = args.iter().position(|a| a == name) else { return Ok(None) };
    if at + 1 >= args.len() {
        return Err(format!("{name} needs a value"));
    }
    args.remove(at);
    Ok(Some(args.remove(at)))
}

fn job(argument: &str, out: &Path) -> Result<Job, String> {
    let (name, folder) = match argument.split_once('=') {
        Some((name, folder)) => (name.to_string(), PathBuf::from(folder)),
        None => {
            let folder = PathBuf::from(argument);
            let name = folder.file_name().ok_or(format!("{argument}: use <name>=<folder>"))?;
            (name.to_string_lossy().into_owned(), folder)
        }
    };
    Ok(Job { out: out.join(format!("{name}.pbo")), folder, prefix: None })
}

fn run(mut args: Vec<String>) -> Result<Vec<Report>, String> {
    let key = option(&mut args, "--key")?.map(|p| Key::load(Path::new(&p))).transpose()?;
    let prefix = option(&mut args, "--prefix")?;
    let (allow, skip) = (option(&mut args, "--allow")?, option(&mut args, "--skip")?);
    if let Some(unknown) = args.iter().find(|a| a.starts_with("--")) {
        return Err(format!("unknown option {unknown}"));
    }
    if args.len() < 2 {
        return Err(HELP.into());
    }
    let command = args.remove(0);
    let packs = command == "pack" || command == "build";
    if !packs && (allow.is_some() || skip.is_some()) || command != "pack" && prefix.is_some() {
        return Err(format!("{command} does not take --prefix, --allow or --skip"));
    }
    if command != "verify" && key.as_ref().is_some_and(|k| !k.is_private()) {
        return Err("signing needs a .biprivatekey, this key is public".into());
    }
    let rules = Rules {
        allowed: source::list(allow.as_deref().unwrap_or(source::ALLOWED)),
        skipped_folders: source::list(skip.as_deref().unwrap_or_default()),
    };
    let jobs = match (command.as_str(), &args[..]) {
        ("pack", [folder, out]) => vec![Job { folder: folder.into(), out: out.into(), prefix }],
        ("build", [out, folders @ ..]) if !folders.is_empty() => {
            folders.iter().map(|f| job(f, Path::new(out))).collect::<Result<_, _>>()?
        }
        ("sign" | "verify", pbos) => {
            let key = key.ok_or(format!("{command} needs --key"))?;
            let work = if command == "sign" { build::sign } else { build::verify };
            return Ok(build::each(pbos, |pbo| build::report(Path::new(pbo), work(Path::new(pbo), &key))));
        }
        _ => return Err(HELP.into()),
    };
    let mut names: Vec<_> = jobs.iter().map(|j| j.out.to_string_lossy().to_lowercase()).collect();
    names.sort();
    if let Some(twice) = names.windows(2).find(|pair| pair[0] == pair[1]) {
        return Err(format!("two folders write {}", twice[0]));
    }
    Ok(build::each(&jobs, |job| build::report(&job.out, build::pack(job, key.as_ref(), &rules))))
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{HELP}\n\nDEFAULT --allow\n  {}", source::ALLOWED);
        return ExitCode::SUCCESS;
    }
    let json = args.iter().position(|a| a == "--json").map(|at| args.remove(at)).is_some();
    let results = match run(args) {
        Ok(results) => results,
        Err(e) => {
            if json {
                println!("{}", serde_json::json!({ "ok": false, "error": e, "results": [] }));
            } else {
                eprintln!("{e}");
            }
            return ExitCode::from(2);
        }
    };
    let ok = results.iter().all(|r| r.error.is_none());
    if json {
        println!("{}", serde_json::json!({ "ok": ok, "results": results }));
    } else {
        results.iter().for_each(Report::print);
    }
    if ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
}
