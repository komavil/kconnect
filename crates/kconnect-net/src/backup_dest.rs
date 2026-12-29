//! Destinations des sauvegardes de l'application (`.kbak`) : dossier (local, partage SMB monté ou chemin UNC
//! Windows, dossier NFS monté) ou serveur SFTP. Dépôt atomique (`<nom>.part` puis renommage), rétention des N
//! sauvegardes les plus récentes **de ce poste** (les fichiers des autres postes ne sont jamais touchés), liste,
//! récupération et test d'écriture.

use std::path::{Path, PathBuf};

use kconnect_core::appbackup::{self, EXTENSION};
use kconnect_i18n::tf;
use russh_sftp::protocol::OpenFlags;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::ssh::{SshSession, SshTarget};

/// Destination de sauvegarde.
#[derive(Clone)]
pub enum Dest {
    /// Dossier accessible par le système de fichiers.
    Folder(PathBuf),
    /// Dossier d'un serveur SFTP (relatif au dossier personnel, ou absolu).
    Sftp { target: SshTarget, dir: String },
}

/// Fichier `.kbak` présent dans la destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub size: u64,
}

/// Bilan d'un dépôt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deposit {
    /// Emplacement lisible du fichier déposé.
    pub location: String,
    /// Sauvegardes anciennes de ce poste supprimées par la rétention.
    pub removed: Vec<String>,
}

fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains(['/', '\\', '\0']) || name.starts_with('.') {
        return Err(tf!("nom de fichier refusé : {name}", "file name refused: {name}"));
    }
    Ok(())
}

fn sftp_join(dir: &str, name: &str) -> String {
    let d = dir.trim();
    if d.is_empty() || d == "." {
        name.to_string()
    } else {
        format!("{}/{name}", d.trim_end_matches('/'))
    }
}

impl Dest {
    /// Description lisible (journal, messages).
    pub fn describe(&self) -> String {
        match self {
            Dest::Folder(p) => p.display().to_string(),
            Dest::Sftp { target, dir } => format!("sftp://{}@{}:{}/{}", target.username, target.host, target.port, dir.trim_start_matches('/')),
        }
    }

    /// Dépose `bytes` sous `name`, puis applique la rétention (`keep` sauvegardes de l'hôte `host`).
    pub async fn deposit(&self, name: &str, bytes: Vec<u8>, host: &str, keep: usize) -> Result<Deposit, String> {
        check_name(name)?;
        match self {
            Dest::Folder(dir) => {
                let (dir, name, host) = (dir.clone(), name.to_string(), host.to_string());
                tokio::task::spawn_blocking(move || folder_deposit(&dir, &name, &bytes, &host, keep)).await.map_err(|e| e.to_string())?
            }
            Dest::Sftp { target, dir } => {
                let (sess, sftp) = sftp_open(target).await?;
                let r = sftp_deposit(&sftp, dir, name, &bytes, host, keep).await;
                let _ = sftp.close().await;
                sess.disconnect().await;
                r.map(|removed| Deposit { location: format!("{}/{name}", self.describe().trim_end_matches('/')), removed })
            }
        }
    }

    /// Sauvegardes `.kbak` présentes (tous postes), les plus récentes d'abord.
    pub async fn list(&self) -> Result<Vec<Listed>, String> {
        let mut v = match self {
            Dest::Folder(dir) => {
                let dir = dir.clone();
                tokio::task::spawn_blocking(move || folder_list(&dir)).await.map_err(|e| e.to_string())??
            }
            Dest::Sftp { target, dir } => {
                let (sess, sftp) = sftp_open(target).await?;
                let r = sftp_list(&sftp, dir).await;
                let _ = sftp.close().await;
                sess.disconnect().await;
                r?
            }
        };
        v.sort_by(|a, b| stamp_any(&b.name).cmp(&stamp_any(&a.name)).then_with(|| b.name.cmp(&a.name)));
        Ok(v)
    }

    /// Lit une sauvegarde de la destination.
    pub async fn fetch(&self, name: &str) -> Result<Vec<u8>, String> {
        check_name(name)?;
        match self {
            Dest::Folder(dir) => {
                let p = dir.join(name);
                tokio::fs::read(&p).await.map_err(|e| format!("{} : {e}", p.display()))
            }
            Dest::Sftp { target, dir } => {
                let (sess, sftp) = sftp_open(target).await?;
                let r = async {
                    let mut f = sftp.open_with_flags(sftp_join(dir, name), OpenFlags::READ).await.map_err(|e| e.to_string())?;
                    let mut b = vec![];
                    f.read_to_end(&mut b).await.map_err(|e| e.to_string())?;
                    Ok::<_, String>(b)
                }
                .await;
                let _ = sftp.close().await;
                sess.disconnect().await;
                r
            }
        }
    }

    /// Test : connexion, création du dossier si besoin, écriture, relecture et suppression d'un petit fichier.
    /// Renvoie le nombre de sauvegardes `.kbak` déjà présentes.
    pub async fn test(&self) -> Result<usize, String> {
        let probe = format!("kconnect-test-{}.tmp", uuid::Uuid::new_v4().simple());
        let content = b"kconnect : test d'ecriture de la destination de sauvegarde\n".to_vec();
        match self {
            Dest::Folder(dir) => {
                let dir = dir.clone();
                tokio::task::spawn_blocking(move || {
                    std::fs::create_dir_all(&dir).map_err(|e| format!("{} : {e}", dir.display()))?;
                    let p = dir.join(&probe);
                    std::fs::write(&p, &content).map_err(|e| format!("{} : {e}", p.display()))?;
                    let back = std::fs::read(&p).map_err(|e| format!("{} : {e}", p.display()));
                    let _ = std::fs::remove_file(&p);
                    if back? != content {
                        return Err(tf!("{} : relecture différente", "{}: read-back differs", p.display()));
                    }
                    Ok(folder_list(&dir)?.len())
                })
                .await
                .map_err(|e| e.to_string())?
            }
            Dest::Sftp { target, dir } => {
                let (sess, sftp) = sftp_open(target).await?;
                let r = async {
                    sftp_mkdirs(&sftp, dir).await?;
                    let p = sftp_join(dir, &probe);
                    let mut f = sftp.open_with_flags(&p, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE).await.map_err(|e| format!("{p} : {e}"))?;
                    f.write_all(&content).await.map_err(|e| format!("{p} : {e}"))?;
                    f.shutdown().await.map_err(|e| format!("{p} : {e}"))?;
                    let mut back = vec![];
                    let mut f = sftp.open_with_flags(&p, OpenFlags::READ).await.map_err(|e| format!("{p} : {e}"))?;
                    f.read_to_end(&mut back).await.map_err(|e| format!("{p} : {e}"))?;
                    let _ = sftp.remove_file(&p).await;
                    if back != content {
                        return Err(tf!("{p} : relecture différente", "{p}: read-back differs"));
                    }
                    Ok(sftp_list(&sftp, dir).await?.len())
                }
                .await;
                let _ = sftp.close().await;
                sess.disconnect().await;
                r
            }
        }
    }
}

/// Horodatage `AAAAMMJJ-HHMMSS` d'un nom normé, quel que soit l'hôte (tri de la liste).
fn stamp_any(name: &str) -> String {
    let Some(stem) = name.strip_suffix(&format!(".{EXTENSION}")) else { return String::new() };
    let Some(i) = stem.rfind("-v") else { return String::new() };
    let head = &stem[..i];
    head.get(head.len().saturating_sub(15)..).unwrap_or("").to_string()
}

fn is_kbak(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(&format!(".{EXTENSION}")) && !name.starts_with('.')
}

fn folder_list(dir: &Path) -> Result<Vec<Listed>, String> {
    let rd = std::fs::read_dir(dir).map_err(|e| format!("{} : {e}", dir.display()))?;
    let mut out = vec![];
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if is_kbak(&name) && e.file_type().is_ok_and(|t| t.is_file()) {
            out.push(Listed { name, size: e.metadata().map(|m| m.len()).unwrap_or(0) });
        }
    }
    Ok(out)
}

fn folder_deposit(dir: &Path, name: &str, bytes: &[u8], host: &str, keep: usize) -> Result<Deposit, String> {
    use std::io::Write;
    std::fs::create_dir_all(dir).map_err(|e| format!("{} : {e}", dir.display()))?;
    let part = dir.join(format!("{name}.part"));
    let dst = dir.join(name);
    let w = (|| {
        let mut f = std::fs::File::create(&part)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&part, &dst)
    })();
    if let Err(e) = w {
        let _ = std::fs::remove_file(&part);
        return Err(format!("{} : {e}", dst.display()));
    }
    // relecture : la taille déposée doit être celle de la sauvegarde
    let len = std::fs::metadata(&dst).map(|m| m.len()).map_err(|e| format!("{} : {e}", dst.display()))?;
    if len != bytes.len() as u64 {
        return Err(tf!("{} : {len} octets écrits sur {}", "{}: {len} bytes written out of {}", dst.display(), bytes.len()));
    }
    let names: Vec<String> = folder_list(dir)?.into_iter().map(|l| l.name).collect();
    let mut removed = vec![];
    for old in appbackup::retention(&names, host, keep) {
        if std::fs::remove_file(dir.join(&old)).is_ok() {
            removed.push(old);
        }
    }
    Ok(Deposit { location: dst.display().to_string(), removed })
}

async fn sftp_open(target: &SshTarget) -> Result<(SshSession, russh_sftp::client::SftpSession), String> {
    let sess = SshSession::connect(target).await.map_err(|e| e.to_string())?;
    let sftp = sess.sftp().await.map_err(|e| e.to_string())?;
    Ok((sess, sftp))
}

/// Crée le dossier distant et ses parents s'ils manquent.
async fn sftp_mkdirs(sftp: &russh_sftp::client::SftpSession, dir: &str) -> Result<(), String> {
    let d = dir.trim().trim_end_matches('/');
    if d.is_empty() || d == "." {
        return Ok(());
    }
    let mut cur = if d.starts_with('/') { String::from("/") } else { String::new() };
    for part in d.split('/').filter(|p| !p.is_empty()) {
        if !cur.is_empty() && !cur.ends_with('/') {
            cur.push('/');
        }
        cur.push_str(part);
        if sftp.metadata(&cur).await.is_err() {
            sftp.create_dir(&cur).await.map_err(|e| format!("{cur} : {e}"))?;
        }
    }
    Ok(())
}

async fn sftp_list(sftp: &russh_sftp::client::SftpSession, dir: &str) -> Result<Vec<Listed>, String> {
    let d = if dir.trim().is_empty() { "." } else { dir.trim() };
    let mut out = vec![];
    for e in sftp.read_dir(d).await.map_err(|e| format!("{d} : {e}"))? {
        let name = e.file_name().to_string();
        let m = e.metadata();
        if is_kbak(&name) && !m.is_dir() {
            out.push(Listed { name, size: m.size.unwrap_or(0) });
        }
    }
    Ok(out)
}

async fn sftp_deposit(sftp: &russh_sftp::client::SftpSession, dir: &str, name: &str, bytes: &[u8], host: &str, keep: usize) -> Result<Vec<String>, String> {
    sftp_mkdirs(sftp, dir).await?;
    let part = sftp_join(dir, &format!("{name}.part"));
    let dst = sftp_join(dir, name);
    let w = async {
        let mut f = sftp.open_with_flags(&part, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE).await.map_err(|e| e.to_string())?;
        f.write_all(bytes).await.map_err(|e| e.to_string())?;
        f.shutdown().await.map_err(|e| e.to_string())?;
        sftp.rename(&part, &dst).await.map_err(|e| e.to_string())
    }
    .await;
    if let Err(e) = w {
        let _ = sftp.remove_file(&part).await;
        return Err(format!("{dst} : {e}"));
    }
    let len = sftp.metadata(&dst).await.map_err(|e| format!("{dst} : {e}"))?.size.unwrap_or(0);
    if len != bytes.len() as u64 {
        return Err(tf!("{dst} : {len} octets écrits sur {}", "{dst}: {len} bytes written out of {}", bytes.len()));
    }
    let names: Vec<String> = sftp_list(sftp, dir).await?.into_iter().map(|l| l.name).collect();
    let mut removed = vec![];
    for old in appbackup::retention(&names, host, keep) {
        if sftp.remove_file(sftp_join(dir, &old)).await.is_ok() {
            removed.push(old);
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tri_par_horodatage() {
        assert_eq!(stamp_any("kconnect-poste-a-20261226-020000-v0.2.3.kbak"), "20261226-020000");
        assert_eq!(stamp_any("autre.kbak"), "");
        assert!(is_kbak("x.KBAK") && !is_kbak("x.kbak.part") && !is_kbak(".x.kbak"));
        assert!(check_name("../x.kbak").is_err() && check_name("a\\b").is_err() && check_name("kconnect-a.kbak").is_ok());
        assert_eq!(sftp_join("", "a"), "a");
        assert_eq!(sftp_join("/srv/b/", "a"), "/srv/b/a");
    }

    #[tokio::test]
    async fn dossier_depot_retention_liste_lecture() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("nas/kconnect");
        let dest = Dest::Folder(dir.clone());
        assert_eq!(dest.test().await.unwrap(), 0);
        std::fs::write(dir.join("kconnect-autre-20200101-000000-v0.2.3.kbak"), b"x").unwrap();
        for day in 1..=5 {
            let name = format!("kconnect-poste01-202612{day:02}-020000-v0.2.3.kbak");
            let dep = dest.deposit(&name, vec![day as u8; 100], "poste01", 3).await.unwrap();
            assert!(dep.location.ends_with(&name));
        }
        let l = dest.list().await.unwrap();
        let names: Vec<&str> = l.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "kconnect-poste01-20261205-020000-v0.2.3.kbak",
                "kconnect-poste01-20261204-020000-v0.2.3.kbak",
                "kconnect-poste01-20261203-020000-v0.2.3.kbak",
                "kconnect-autre-20200101-000000-v0.2.3.kbak"
            ]
        );
        assert_eq!(dest.fetch("kconnect-poste01-20261204-020000-v0.2.3.kbak").await.unwrap(), vec![4u8; 100]);
        assert!(!std::fs::read_dir(&dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().ends_with(".part")));
        assert_eq!(dest.test().await.unwrap(), 4);
    }
}
