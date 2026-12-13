//! Libreta local de estaciones desatendidas por usuario (`%APPDATA%\Awawa\stations.txt`).
//!
//! Guarda únicamente ID permanente (`XXX-XXX-XXX`) y alias saneado; nunca contraseñas ni claves.
//! Formato de texto versionado (`Awawa-Estaciones 1`), escritura atómica y tolerancia a archivo
//! ilegible o corrupto (se ignora sin impedir conectar).

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use awawa_protocol::SessionId;

use crate::form::sanitize_agent_name;

/// Cabecera de versión del formato de la libreta.
pub const STATIONS_HEADER: &str = "Awawa-Estaciones 1";
/// Tope de estaciones guardadas en la libreta.
pub const MAX_STATIONS: usize = 200;

/// Entrada de la libreta local (solo ID y alias; sin secretos).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StationEntry {
    pub id: SessionId,
    pub alias: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpsertOutcome {
    Added,
    Updated,
    Full,
}

/// Libreta en memoria con persistencia opcional en archivo de texto versionado.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StationBook {
    entries: Vec<StationEntry>,
}

impl StationBook {
    pub fn entries(&self) -> &[StationEntry] {
        &self.entries
    }

    /// Ruta por defecto en `%APPDATA%\Awawa\stations.txt`.
    pub fn default_path() -> Option<PathBuf> {
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|appdata| PathBuf::from(appdata).join("Awawa").join("stations.txt"))
    }

    /// Carga la libreta desde `path`. Si el archivo no existe, es ilegible o está corrupto,
    /// devuelve una libreta vacía sin impedir conectar.
    pub fn load_or_empty(path: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        Self::parse(&text).unwrap_or_default()
    }

    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let mut lines = text.lines();
        let Some(first) = lines.next() else {
            return Err("archivo vacio");
        };
        if first.trim() != STATIONS_HEADER {
            return Err("cabecera de libreta desconocida");
        }
        let mut book = Self::default();
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (id_part, alias_part) = match line.split_once('\t') {
                Some((i, a)) => (i.trim(), a),
                None => (trimmed, ""),
            };
            let Ok(id) = SessionId::parse(id_part) else {
                continue;
            };
            let alias = sanitize_agent_name(alias_part);
            if book.entries.iter().any(|e| e.id == id) {
                continue;
            }
            if book.entries.len() >= MAX_STATIONS {
                break;
            }
            book.entries.push(StationEntry { id, alias });
        }
        Ok(book)
    }

    pub fn render(&self) -> String {
        let mut out = String::from(STATIONS_HEADER);
        out.push('\n');
        for entry in &self.entries {
            out.push_str(&entry.id.formatted());
            if !entry.alias.is_empty() {
                out.push('\t');
                out.push_str(&entry.alias);
            }
            out.push('\n');
        }
        out
    }

    /// Inserta o actualiza una estación. Si ya existe actualiza el alias (cuando el alias nuevo no
    /// está vacío, o conserva el existente si el técnico dejó el alias en blanco). Si la libreta
    /// está llena y es una estación nueva, devuelve [`UpsertOutcome::Full`] sin agregarla.
    pub fn upsert(&mut self, id: SessionId, raw_alias: &str) -> UpsertOutcome {
        let alias = sanitize_agent_name(raw_alias);
        if let Some(existing) = self.entries.iter_mut().find(|e| e.id == id) {
            if !alias.is_empty() {
                existing.alias = alias;
            }
            return UpsertOutcome::Updated;
        }
        if self.entries.len() >= MAX_STATIONS {
            return UpsertOutcome::Full;
        }
        self.entries.push(StationEntry { id, alias });
        UpsertOutcome::Added
    }

    /// Quita la estación con `id`. Devuelve `true` si existía.
    pub fn remove(&mut self, id: SessionId) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.id != id);
        self.entries.len() != before
    }

    /// Persiste de forma atómica (temporal + rename).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let mut tmp_name = path
            .file_name()
            .ok_or("ruta sin nombre de archivo")?
            .to_owned();
        tmp_name.push(format!(".{}.tmp", std::process::id()));
        let tmp = path.with_file_name(tmp_name);
        let _ = std::fs::remove_file(&tmp);
        let data = self.render();
        let res = (|| -> Result<(), String> {
            let mut file = File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
            file.write_all(data.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            drop(file);
            std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(s: &str) -> SessionId {
        SessionId::parse(s).unwrap()
    }

    #[test]
    fn upsert_update_remove_and_persist_roundtrip() {
        let dir = std::env::temp_dir().join(format!("awawa-stations-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("stations.txt");

        let mut book = StationBook::load_or_empty(&path);
        assert!(book.entries().is_empty());

        assert_eq!(
            book.upsert(sid("482-910-337"), "  Caja\u{0007} 1  "),
            UpsertOutcome::Added
        );
        assert_eq!(book.entries()[0].alias, "Caja 1");
        assert_eq!(
            book.upsert(sid("482-910-337"), "Caja Principal"),
            UpsertOutcome::Updated
        );
        assert_eq!(book.entries()[0].alias, "Caja Principal");
        // Alias vacío al reconectar conserva el alias previo.
        assert_eq!(book.upsert(sid("482-910-337"), ""), UpsertOutcome::Updated);
        assert_eq!(book.entries()[0].alias, "Caja Principal");

        book.save(&path).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.starts_with(STATIONS_HEADER));
        let reloaded = StationBook::load_or_empty(&path);
        assert_eq!(reloaded, book);

        assert!(book.remove(sid("482-910-337")));
        assert!(!book.remove(sid("482-910-337")));
        assert!(book.entries().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cap_is_enforced_and_corrupt_file_is_ignored() {
        let mut book = StationBook::default();
        for i in 0..MAX_STATIONS {
            let id = SessionId::parse(&format!("{}", 100_000_000 + i as u32)).unwrap();
            assert_eq!(book.upsert(id, &format!("PC-{i}")), UpsertOutcome::Added);
        }
        let extra = sid("999-888-777");
        assert_eq!(book.upsert(extra, "Extra"), UpsertOutcome::Full);
        assert_eq!(book.entries().len(), MAX_STATIONS);

        let dir = std::env::temp_dir().join(format!("awawa-stations-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stations.txt");
        std::fs::write(&path, "basura-sin-cabecera\n").unwrap();
        assert!(StationBook::load_or_empty(&path).entries().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
