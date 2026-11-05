//! Lecture des CSV IEEE, partagée entre `build.rs` et la mise à jour à l'exécution.

/// Clé triable : les 48 bits de l'adresse tronqués au préfixe, suivis de la longueur du préfixe.
pub fn key(address: u64, bits: u8) -> u64 {
    let shift = 48 - u32::from(bits);
    ((address >> shift) << shift) << 8 | u64::from(bits)
}

/// Lit un CSV IEEE (`Registry,Assignment,Organization Name,Organization Address`).
pub fn parse_csv(text: &str) -> Result<Vec<(u64, String)>, csv::Error> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(text.as_bytes());
    let mut entries = Vec::new();
    for record in reader.records() {
        let record = record?;
        let (Some(assignment), Some(name)) = (record.get(1), record.get(2)) else {
            continue;
        };
        let Some(key) = assignment_key(assignment) else {
            continue;
        };
        let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
        if !name.is_empty() {
            entries.push((key, name));
        }
    }
    Ok(entries)
}

fn assignment_key(assignment: &str) -> Option<u64> {
    let bits = match assignment.len() {
        6 => 24,
        7 => 28,
        9 => 36,
        _ => return None,
    };
    let prefix = u64::from_str_radix(assignment, 16).ok()?;
    Some(key(prefix << (48 - bits), bits as u8))
}
