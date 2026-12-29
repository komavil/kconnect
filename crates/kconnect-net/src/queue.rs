//! File de transferts : travailleurs parallèles (une connexion chacun, comme FileZilla),
//! reprise après échec ou annulation, dossiers développés récursivement.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use tokio::sync::Notify;

use crate::files::{FsError, Progress, RemoteFs, join, list_local};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Download,
    Upload,
}

#[derive(Debug, Clone, PartialEq)]
pub enum JobStatus {
    Queued,
    Running,
    Done(u64),
    Failed(String),
    Cancelled,
}

#[derive(Debug)]
pub struct Job {
    pub id: u64,
    pub direction: Direction,
    pub local: PathBuf,
    pub remote: String,
    pub is_dir: bool,
    pub resume: Mutex<bool>,
    pub status: Mutex<JobStatus>,
    pub progress: Arc<Progress>,
}

impl Job {
    pub fn status(&self) -> JobStatus {
        self.status.lock().unwrap().clone()
    }
}

/// Fabrique de connexions : appelée par chaque travailleur.
pub type FsFactory = Arc<dyn Fn() -> BoxFuture<'static, Result<Box<dyn RemoteFs>, FsError>> + Send + Sync>;

#[derive(Clone)]
pub struct Queue {
    inner: Arc<Inner>,
}

struct Inner {
    jobs: Mutex<Vec<Arc<Job>>>,
    next: Mutex<u64>,
    notify: Notify,
    factory: FsFactory,
}

impl Queue {
    /// Démarre `workers` travailleurs sur le runtime courant.
    pub fn start(factory: FsFactory, workers: usize) -> Self {
        let q = Queue { inner: Arc::new(Inner { jobs: Mutex::new(vec![]), next: Mutex::new(1), notify: Notify::new(), factory }) };
        for _ in 0..workers.max(1) {
            let q2 = q.clone();
            tokio::spawn(async move { q2.worker().await });
        }
        q
    }

    pub fn push(&self, direction: Direction, local: PathBuf, remote: String, is_dir: bool, resume: bool) -> Arc<Job> {
        let id = {
            let mut n = self.inner.next.lock().unwrap();
            *n += 1;
            *n
        };
        let job = Arc::new(Job {
            id,
            direction,
            local,
            remote,
            is_dir,
            resume: Mutex::new(resume),
            status: Mutex::new(JobStatus::Queued),
            progress: Progress::new(),
        });
        self.inner.jobs.lock().unwrap().push(job.clone());
        self.inner.notify.notify_one();
        job
    }

    pub fn jobs(&self) -> Vec<Arc<Job>> {
        self.inner.jobs.lock().unwrap().clone()
    }

    pub fn cancel(&self, id: u64) {
        if let Some(j) = self.jobs().into_iter().find(|j| j.id == id) {
            j.progress.cancel.store(true, Ordering::Relaxed);
            let mut s = j.status.lock().unwrap();
            if *s == JobStatus::Queued {
                *s = JobStatus::Cancelled;
            }
        }
    }

    /// Remet en file un transfert échoué ou annulé, en reprise.
    pub fn retry(&self, id: u64) {
        if let Some(j) = self.jobs().into_iter().find(|j| j.id == id) {
            let mut s = j.status.lock().unwrap();
            if matches!(*s, JobStatus::Failed(_) | JobStatus::Cancelled) {
                j.progress.cancel.store(false, Ordering::Relaxed);
                *j.resume.lock().unwrap() = true;
                *s = JobStatus::Queued;
                self.inner.notify.notify_one();
            }
        }
    }

    /// Retire les transferts terminés.
    pub fn clear_done(&self) {
        self.inner.jobs.lock().unwrap().retain(|j| !matches!(j.status(), JobStatus::Done(_)));
    }

    pub fn is_idle(&self) -> bool {
        self.jobs().iter().all(|j| !matches!(j.status(), JobStatus::Queued | JobStatus::Running))
    }

    fn take(&self) -> Option<Arc<Job>> {
        let jobs = self.inner.jobs.lock().unwrap();
        for j in jobs.iter() {
            let mut s = j.status.lock().unwrap();
            if *s == JobStatus::Queued {
                *s = JobStatus::Running;
                return Some(j.clone());
            }
        }
        None
    }

    async fn worker(self) {
        let mut fs: Option<Box<dyn RemoteFs>> = None;
        loop {
            let Some(job) = self.take() else {
                self.inner.notify.notified().await;
                continue;
            };
            if fs.is_none() {
                match (self.inner.factory)().await {
                    Ok(f) => fs = Some(f),
                    Err(e) => {
                        *job.status.lock().unwrap() = JobStatus::Failed(e.to_string());
                        continue;
                    }
                }
            }
            let f = fs.as_mut().unwrap();
            let res = self.run(f.as_mut(), &job).await;
            let st = match res {
                Ok(n) => JobStatus::Done(n),
                Err(FsError::Cancelled) => JobStatus::Cancelled,
                Err(e) => {
                    // connexion peut-être cassée : on la rouvrira pour le prochain transfert
                    if let Some(mut old) = fs.take() {
                        old.close().await;
                    }
                    JobStatus::Failed(e.to_string())
                }
            };
            *job.status.lock().unwrap() = st;
            // d'autres travailleurs peuvent avoir des tâches créées par l'expansion d'un dossier
            self.inner.notify.notify_waiters();
        }
    }

    async fn run(&self, fs: &mut dyn RemoteFs, job: &Job) -> Result<u64, FsError> {
        let resume = *job.resume.lock().unwrap();
        if !job.is_dir {
            return match job.direction {
                Direction::Download => fs.download(&job.remote, &job.local, resume, &job.progress).await,
                Direction::Upload => fs.upload(&job.local, &job.remote, resume, &job.progress).await,
            };
        }
        // dossier : créer la cible puis mettre les enfants en file
        match job.direction {
            Direction::Upload => {
                if fs.size(&job.remote).await?.is_none() {
                    let _ = fs.mkdir(&job.remote).await;
                }
                for e in list_local(&job.local)? {
                    self.push(Direction::Upload, job.local.join(&e.name), join(&job.remote, &e.name), e.is_dir, resume);
                }
            }
            Direction::Download => {
                std::fs::create_dir_all(&job.local)?;
                for e in fs.list(&job.remote).await? {
                    self.push(Direction::Download, job.local.join(&e.name), join(&job.remote, &e.name), e.is_dir, resume);
                }
            }
        }
        Ok(0)
    }
}
