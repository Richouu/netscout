//! Compile les CSV IEEE vendorisés en table triée, embarquée dans le binaire.

use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fmt::Write as _;
use std::path::Path;
use std::{env, fs};

#[path = "src/oui_record.rs"]
mod oui_record;

const SOURCES: [&str; 3] = ["data/oui.csv", "data/mam.csv", "data/oui36.csv"];

fn main() -> Result<(), Box<dyn Error>> {
    let mut entries = BTreeMap::new();
    for source in SOURCES {
        println!("cargo:rerun-if-changed={source}");
        for (key, name) in oui_record::parse_csv(&fs::read_to_string(source)?)? {
            entries.insert(key, name);
        }
    }

    // Les noms sont dédupliqués : un même fabricant possède souvent des centaines de préfixes.
    let mut names = String::new();
    let mut offsets: HashMap<String, usize> = HashMap::new();
    let mut keys_src = String::new();
    let mut offsets_src = String::new();
    for (key, name) in &entries {
        let offset = match offsets.get(name) {
            Some(offset) => *offset,
            None => {
                let offset = names.len();
                names.push_str(name);
                names.push('\n');
                offsets.insert(name.clone(), offset);
                offset
            }
        };
        write!(keys_src, "{key},")?;
        write!(offsets_src, "{offset},")?;
    }

    let out_dir = env::var("OUT_DIR")?;
    let count = entries.len();
    fs::write(Path::new(&out_dir).join("oui_names.txt"), names)?;
    fs::write(
        Path::new(&out_dir).join("oui_table.rs"),
        format!(
            "pub(super) static KEYS: [u64; {count}] = [{keys_src}];\n\
             pub(super) static NAME_OFFSETS: [u32; {count}] = [{offsets_src}];\n\
             pub(super) static NAMES: &str = include_str!(concat!(env!(\"OUT_DIR\"), \"/oui_names.txt\"));\n"
        ),
    )?;
    Ok(())
}
