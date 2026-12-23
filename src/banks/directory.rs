//! Optional FinTS bank directory lookup trait and CSV loader seam.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};

use crate::error::{FinTSError, Result};
use crate::types::{Bic, Blz};
use crate::wire::encoding::decode_bank_text;

/// Single bank directory record mapping a [`Blz`] to its FinTS endpoint URL and optional BIC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BankEntry {
    /// 8-digit German Bankleitzahl.
    pub blz: Blz,
    /// Optional SWIFT BIC.
    pub bic: Option<Bic>,
    /// Human-readable institution name.
    pub name: String,
    /// FinTS 3.0 PIN/TAN HTTPS endpoint URL.
    pub fints_url: String,
}

/// Lookup abstraction for resolving a bank's FinTS endpoint from its [`Blz`].
pub trait BankDirectory: Send + Sync {
    /// Look up the [`BankEntry`] for `blz`, if known.
    fn lookup(&self, blz: &Blz) -> Option<&BankEntry>;
}

/// In-memory [`BankDirectory`] loaded from a semicolon-delimited CSV file.
///
/// Callers can supply either a simplified 4-column CSV (`blz;bic;name;url`) or a
/// DK `fints_institute.csv` export (where column 1 = BLZ, column 2 = name, column 5 = BIC,
/// and the FinTS PIN/TAN HTTPS URL appears in a later column).
///
/// # Examples
///
/// ```
/// use rs_fints::{BankDirectory, Blz, CsvBankDirectory};
///
/// let csv = "blz;bic;name;url\n12030000;BYLADEM1001;DKB;https://fints.dkb.example/fints\n";
/// let dir = CsvBankDirectory::from_reader(csv.as_bytes())?;
/// let entry = dir.lookup(&Blz::new("12030000")?).expect("entry present");
/// assert_eq!(entry.name, "DKB");
/// assert_eq!(entry.fints_url, "https://fints.dkb.example/fints");
/// # Ok::<(), rs_fints::FinTSError>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct CsvBankDirectory {
    entries: HashMap<Blz, BankEntry>,
}

impl CsvBankDirectory {
    /// Load a [`CsvBankDirectory`] from any [`Read`] source (supporting UTF-8 and ISO-8859-1).
    pub fn from_reader<R: Read>(reader: R) -> Result<Self> {
        let mut buf_reader = BufReader::new(reader);
        let mut line_bytes = Vec::new();
        let mut entries = HashMap::new();

        loop {
            line_bytes.clear();
            let n = buf_reader.read_until(b'\n', &mut line_bytes).map_err(|e| {
                FinTSError::Parse(format!("failed reading bank directory CSV: {e}"))
            })?;
            if n == 0 {
                break;
            }

            let line = decode_bank_text(&line_bytes);
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            let cols: Vec<&str> = trimmed.split(';').map(str::trim).collect();
            if let Some(entry) = parse_csv_row(&cols) {
                entries.insert(entry.blz.clone(), entry);
            }
        }

        Ok(Self { entries })
    }

    /// Number of loaded bank entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries were loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl BankDirectory for CsvBankDirectory {
    fn lookup(&self, blz: &Blz) -> Option<&BankEntry> {
        self.entries.get(blz)
    }
}

fn parse_csv_row(cols: &[&str]) -> Option<BankEntry> {
    if cols.len() < 4 {
        return None;
    }

    // Detect 4-column simple format: blz;bic;name;https://...
    if let Ok(blz) = Blz::new(cols[0])
        && let Some(url) = cols.iter().rev().find(|c| c.starts_with("https://"))
    {
        let bic = if cols.len() == 4 {
            Bic::new(cols[1]).ok()
        } else {
            cols.iter().skip(1).find_map(|c| Bic::new(c).ok())
        };
        let name = if cols.len() == 4 {
            cols[2].to_owned()
        } else {
            cols[1].to_owned()
        };
        return Some(BankEntry {
            blz,
            bic,
            name,
            fints_url: (*url).to_owned(),
        });
    }

    // Detect DK fints_institute.csv format where col 0 is row number and col 1 is BLZ
    if cols.len() >= 6
        && let Ok(blz) = Blz::new(cols[1])
        && let Some(url) = cols.iter().rev().find(|c| c.starts_with("https://"))
    {
        let name = cols[2].to_owned();
        let bic = cols.iter().skip(2).find_map(|c| Bic::new(c).ok());
        return Some(BankEntry {
            blz,
            bic,
            name,
            fints_url: (*url).to_owned(),
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_and_dk_style_csv_rows() {
        let csv = concat!(
            "blz;bic;name;url\n",
            "12030000;BYLADEM1001;DKB;https://fints.dkb.example/fints\n",
            "1;50010517;ING-DiBa;Frankfurt;ING;INGDDEFFXXX;;;;https://fints.ing.example/fints\n"
        );
        let dir = CsvBankDirectory::from_reader(csv.as_bytes()).unwrap();
        assert_eq!(dir.len(), 2);

        let dkb = dir.lookup(&Blz::new("12030000").unwrap()).unwrap();
        assert_eq!(dkb.bic.as_ref().map(Bic::as_str), Some("BYLADEM1001"));
        assert_eq!(dkb.fints_url, "https://fints.dkb.example/fints");

        let ing = dir.lookup(&Blz::new("50010517").unwrap()).unwrap();
        assert_eq!(ing.bic.as_ref().map(Bic::as_str), Some("INGDDEFFXXX"));
        assert_eq!(ing.fints_url, "https://fints.ing.example/fints");
    }
}
