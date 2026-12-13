//! Print job model + spool persistence — a port of `scheduler/job.c`.
//!
//! Jobs live under `RequestRoot` (default `/var/spool/cups`):
//! - `d%05d-%03d`: document data files (e.g. `d00012-001`, `d100000-001`)
//! - `c%05d`: IPP-serialized job-attribute control file (variable-width
//!   numeric suffix `c<id>`, supporting IDs >= 100,000)
//! - `job.cache`: optional fast-boot index in `CacheDir`
//!
//! Spool files are written atomically in the target directory with
//! `O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0600`, `fsync`, and `rename`.

use ipp_codec::model::{Attribute, IppMessage, Text, Value};
use ipp_codec::tags;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default permissions for spool control (`c*`) and data (`d*`) files (`0600`).
pub const SPOOL_FILE_MODE: u32 = 0o600;

/// Default permissions for `job.cache` (`0600`).
pub const CACHE_FILE_MODE: u32 = 0o600;

/// Hard maximum byte size when reading spool control (`c*`) or `job.cache` files (`BUG-119`).
pub const MAX_CONTROL_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// IPP `job-state` enum values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum JobState {
    Pending = 3,
    PendingHeld = 4,
    Processing = 5,
    ProcessingStopped = 6,
    Canceled = 7,
    Aborted = 8,
    Completed = 9,
}

impl JobState {
    #[must_use]
    pub fn from_i32(v: i32) -> Option<Self> {
        Some(match v {
            3 => Self::Pending,
            4 => Self::PendingHeld,
            5 => Self::Processing,
            6 => Self::ProcessingStopped,
            7 => Self::Canceled,
            8 => Self::Aborted,
            9 => Self::Completed,
            _ => return None,
        })
    }

    /// Whether the job is finished.
    #[must_use]
    pub fn is_final(self) -> bool {
        matches!(self, Self::Canceled | Self::Aborted | Self::Completed)
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::PendingHeld => "pending-held",
            Self::Processing => "processing",
            Self::ProcessingStopped => "processing-stopped",
            Self::Canceled => "canceled",
            Self::Aborted => "aborted",
            Self::Completed => "completed",
        }
    }
}

/// How startup crash recovery handles jobs persisted in `Processing` state
/// (whose `backend_pid` is `None` after an unclean daemon restart).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CrashRecoveryPolicy {
    /// Transition interrupted `Processing` jobs back to `Pending` so the
    /// scheduler cleanly re-runs them instead of permanently wedging the queue.
    #[default]
    Requeue,
    /// Transition interrupted `Processing` jobs to `Aborted`.
    Abort,
}

/// One document in a job (`job->files[i]` analogue).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobFile {
    /// File number (1-based; `d%05d-%03d`).
    pub num: u32,
    /// Detected/declared MIME type.
    pub filetype: String,
    /// Byte size on disk.
    pub size: u64,
    /// Filename the client supplied (`document-name`).
    pub name: String,
    /// `document-format` as submitted.
    pub format: String,
}

/// A queued print job (`cupsd_job_t` analogue).
#[derive(Debug, Clone)]
pub struct Job {
    pub id: i32,
    pub state: JobState,
    /// `job-state-reasons`.
    pub reasons: Vec<String>,
    pub priority: i32,
    /// Owning user.
    pub username: String,
    /// Hostname or IP address of the client that submitted the job
    /// (`job-originating-host-name`, persisted in `c<id>` and `job.cache`, `BUG-68`).
    pub originating_host: String,
    /// Target printer queue name.
    pub dest: String,
    /// Original IPP job-attributes (client-submitted + synthesized).
    pub attrs: Vec<Attribute>,
    /// Whether `attrs` has been populated from `c<id>` (or created fresh in memory).
    /// `false` for fast-boot `job.cache` entries whose control file has not yet been
    /// loaded (`BUG-35`).
    pub attrs_loaded: bool,
    pub files: Vec<JobFile>,
    pub created_at: i64,
    /// When the job entered `Processing` (`time-at-processing`).
    pub processing_at: Option<i64>,
    pub completed_at: Option<i64>,
    /// Running filter-pipeline backend pid, if any.
    pub backend_pid: Option<i32>,
    pub copies: i32,
    pub title: String,
    /// `document-format` of the primary file.
    pub format: String,
    /// RFC 4122 UUID v4 URI (`urn:uuid:...`).
    pub job_uuid: String,
    /// `job-hold-until` keyword/specification, if held.
    pub hold_until: Option<String>,
    /// Key-value print options (`cupsParseOptions` / filter argv[5]).
    pub options: BTreeMap<String, String>,
}

impl Job {
    /// Fallible job constructor backed by `yindle_sys::fill_random` (zero FDs,
    /// no `.expect()` panic on OS CSPRNG error, `BUG-88`).
    pub fn try_new(
        id: i32,
        dest: impl Into<String>,
        username: impl Into<String>,
    ) -> io::Result<Self> {
        let uuid = try_uuid_v4()?;
        Ok(Self {
            id,
            state: JobState::Pending,
            reasons: vec!["job-incoming".into()],
            priority: 50,
            username: username.into(),
            originating_host: String::new(),
            dest: dest.into(),
            attrs: Vec::new(),
            attrs_loaded: true,
            files: Vec::new(),
            created_at: now(),
            processing_at: None,
            completed_at: None,
            backend_pid: None,
            copies: 1,
            title: String::new(),
            format: "application/octet-stream".into(),
            job_uuid: format!("urn:uuid:{uuid}"),
            hold_until: None,
            options: BTreeMap::new(),
        })
    }

    pub fn new(id: i32, dest: impl Into<String>, username: impl Into<String>) -> Self {
        Self::try_new(id, dest, username).expect("OS CSPRNG unavailable for UUID v4 generation")
    }

    /// Ensure full client IPP attributes (`self.attrs`) are loaded from `c<id>`
    /// for jobs originally hydrated from `job.cache` (`BUG-35`).
    pub fn ensure_attrs_loaded(&mut self, root: &Path) -> io::Result<()> {
        if self.attrs_loaded {
            return Ok(());
        }
        let cpath = Self::control_path(root, self.id);
        match Self::load(&cpath) {
            Ok(disk) => {
                // Preserve any in-memory additions while merging disk client attrs.
                let mut merged = disk.attrs;
                for attr in &self.attrs {
                    merged.retain(|existing| existing.name != attr.name);
                    merged.push(attr.clone());
                }
                self.attrs = merged;
                self.attrs_loaded = true;
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.attrs_loaded = true;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Control-file path: `RequestRoot/c%05d` (variable width for IDs >= 100,000).
    #[must_use]
    pub fn control_path(root: &Path, id: i32) -> PathBuf {
        root.join(format!("c{id:05}"))
    }

    /// Data-file path: `RequestRoot/d%05d-%03d`.
    #[must_use]
    pub fn data_path(root: &Path, id: i32, num: u32) -> PathBuf {
        root.join(format!("d{id:05}-{num:03}"))
    }

    /// Atomically write a spool document data file (`d%05d-%03d`) with
    /// `O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0600`, `fsync`, and `rename`.
    pub fn write_data_file(root: &Path, id: i32, num: u32, data: &[u8]) -> io::Result<PathBuf> {
        let path = Self::data_path(root, id, num);
        write_atomic(&path, data, SPOOL_FILE_MODE)?;
        Ok(path)
    }

    /// Serialize `job-attributes` to the control file (`cupsdSaveJob`).
    ///
    /// If `self.attrs_loaded` is `false` (cache-hydrated job whose full `c<id>`
    /// was not yet read into RAM), merges existing on-disk `c<id>` attributes
    /// first so client-submitted IPP attributes are never erased (`BUG-35`).
    pub fn save(&self, root: &Path) -> io::Result<()> {
        let mut msg = IppMessage::new(ipp_codec::ops::op::PRINT_JOB);
        msg.request_id = self.id;
        let g = msg.group_mut(tags::JOB);
        if self.attrs_loaded {
            g.attributes.clone_from(&self.attrs);
        } else {
            if let Ok(disk) = Self::load(&Self::control_path(root, self.id)) {
                g.attributes = disk.attrs;
            }
            for attr in &self.attrs {
                g.attributes.retain(|existing| existing.name != attr.name);
                g.attributes.push(attr.clone());
            }
        }

        // Bookkeeping attrs live in the same set so a restart rebuilds the
        // job verbatim.
        upsert(&mut msg, "job-id", tags::INTEGER, Value::Integer(self.id));
        upsert(
            &mut msg,
            "job-state",
            tags::ENUM,
            Value::Enum(self.state as i32),
        );
        upsert(
            &mut msg,
            "job-priority",
            tags::INTEGER,
            Value::Integer(self.priority),
        );
        upsert(
            &mut msg,
            "copies",
            tags::INTEGER,
            Value::Integer(self.copies),
        );
        upsert(
            &mut msg,
            "job-printer-uri",
            tags::URI,
            Value::Uri(Text::from(format!(
                "ipp://localhost/printers/{}",
                self.dest
            ))),
        );
        upsert(
            &mut msg,
            "job-originating-user-name",
            tags::NAME,
            Value::Name(Text::from(self.username.as_str())),
        );
        upsert(
            &mut msg,
            "job-name",
            tags::NAME,
            Value::Name(Text::from(self.title.as_str())),
        );
        upsert(
            &mut msg,
            "document-format",
            tags::MIMETYPE,
            Value::MimeMediaType(Text::from(self.format.as_str())),
        );
        upsert(
            &mut msg,
            "job-uuid",
            tags::URI,
            Value::Uri(Text::from(self.job_uuid.as_str())),
        );
        upsert(
            &mut msg,
            "time-at-creation",
            tags::INTEGER,
            Value::Integer(i32::try_from(self.created_at).unwrap_or(i32::MAX)),
        );
        save_optional_attrs(&mut msg, self);
        save_files_attrs(&mut msg, &self.files);

        let bytes = ipp_codec::encode(&msg).map_err(|e| io::Error::other(e.to_string()))?;
        write_atomic(&Self::control_path(root, self.id), &bytes, SPOOL_FILE_MODE)
    }

    /// Load a job from its control file (`cupsdLoadAllJobs` per file).
    ///
    /// Opens the control file with `O_NONBLOCK | O_NOFOLLOW` + `S_IFREG` via
    /// `yindle-sys` and caps reads at [`MAX_CONTROL_FILE_BYTES`] (`BUG-119`).
    /// Rejects non-positive `job-id` or filename-to-`job-id` mismatches (`BUG-85`).
    pub fn load(path: &Path) -> io::Result<Self> {
        let buf = sys::read_file_nofollow_bounded(path, MAX_CONTROL_FILE_BYTES)?;
        let (msg, _) = ipp_codec::decode(&buf)
            .map_err(|e| io::Error::other(format!("bad control file: {e}")))?;
        let get_i = |name: &str| -> Option<i32> {
            find(&msg, name).and_then(|v| match v {
                Value::Integer(i) | Value::Enum(i) => Some(*i),
                _ => None,
            })
        };
        let get_t = |name: &str| -> Option<String> { find(&msg, name).and_then(value_to_string) };

        // BUG-85: Validate `job-id > 0` and match against `c<id>` filename when present.
        let file_id = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(parse_control_filename);
        let id = match (get_i("job-id"), file_id) {
            (Some(attr_id), _) if attr_id <= 0 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid non-positive job-id {attr_id}"),
                ));
            }
            (Some(attr_id), Some(fid)) if attr_id != fid => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("control filename id {fid} does not match job-id {attr_id}"),
                ));
            }
            (Some(attr_id), _) => attr_id,
            (None, Some(fid)) => fid,
            (None, None) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "control file missing valid positive job-id",
                ));
            }
        };
        let state =
            JobState::from_i32(get_i("job-state").unwrap_or(3)).unwrap_or(JobState::Pending);
        let dest_uri = get_t("job-printer-uri").unwrap_or_default();
        let dest = dest_uri.rsplit('/').next().unwrap_or("").to_string();
        let files = load_files_attrs(&msg, path, id);
        let reasons: Vec<String> = find_all(&msg, "job-state-reasons")
            .into_iter()
            .filter_map(value_to_string)
            .filter(|r| !r.is_empty())
            .collect();
        let job_uuid = match get_t("job-uuid").filter(|u| !u.is_empty()) {
            Some(u) => u,
            None => format!("urn:uuid:{}", try_uuid_v4()?),
        };
        let hold_until = get_t("job-hold-until").filter(|h| !h.is_empty());
        let mut options = BTreeMap::new();
        for v in find_all(&msg, "job-options") {
            if let Some(s) = value_to_string(v) {
                if let Some((k, val)) = decode_option_pair(&s) {
                    options.insert(k, val);
                }
            }
        }

        Ok(Self {
            id,
            state,
            reasons,
            priority: get_i("job-priority").unwrap_or(50),
            username: get_t("job-originating-user-name").unwrap_or_else(|| "anonymous".into()),
            originating_host: get_t("job-originating-host-name").unwrap_or_default(),
            dest,
            attrs: msg
                .groups
                .first()
                .map(|g| g.attributes.clone())
                .unwrap_or_default(),
            attrs_loaded: true,
            files,
            created_at: get_i("time-at-creation").map_or_else(now, i64::from),
            processing_at: get_i("time-at-processing").map(i64::from),
            completed_at: get_i("time-at-completed").map(i64::from),
            backend_pid: None,
            copies: get_i("copies").unwrap_or(1),
            title: get_t("job-name").unwrap_or_default(),
            format: get_t("document-format").unwrap_or_else(|| "application/octet-stream".into()),
            job_uuid,
            hold_until,
            options,
        })
    }
}

fn save_optional_attrs(msg: &mut IppMessage, job: &Job) {
    if job.originating_host.is_empty() {
        remove_attr(msg, "job-originating-host-name");
    } else {
        upsert(
            msg,
            "job-originating-host-name",
            tags::NAME,
            Value::Name(Text::from(job.originating_host.as_str())),
        );
    }
    if let Some(t) = job.processing_at {
        upsert(
            msg,
            "time-at-processing",
            tags::INTEGER,
            Value::Integer(i32::try_from(t).unwrap_or(i32::MAX)),
        );
    } else {
        remove_attr(msg, "time-at-processing");
    }
    if let Some(t) = job.completed_at {
        upsert(
            msg,
            "time-at-completed",
            tags::INTEGER,
            Value::Integer(i32::try_from(t).unwrap_or(i32::MAX)),
        );
    } else {
        remove_attr(msg, "time-at-completed");
    }
    if job.reasons.is_empty() {
        remove_attr(msg, "job-state-reasons");
    } else {
        upsert_n(
            msg,
            "job-state-reasons",
            tags::KEYWORD,
            job.reasons
                .iter()
                .map(|r| Value::Keyword(Text::from(r.as_str())))
                .collect(),
        );
    }
    if let Some(ref hold) = job.hold_until {
        upsert(
            msg,
            "job-hold-until",
            tags::KEYWORD,
            Value::Keyword(Text::from(hold.as_str())),
        );
    } else {
        remove_attr(msg, "job-hold-until");
    }
    if job.options.is_empty() {
        remove_attr(msg, "job-options");
    } else {
        upsert_n(
            msg,
            "job-options",
            tags::TEXT,
            job.options
                .iter()
                .map(|(k, v)| Value::Text(Text::from(encode_option_pair(k, v))))
                .collect(),
        );
    }
}

fn save_files_attrs(msg: &mut IppMessage, files: &[JobFile]) {
    if files.is_empty() {
        remove_attr(msg, "job-document-files");
        remove_attr(msg, "job-document-numbers");
        remove_attr(msg, "job-document-sizes");
        remove_attr(msg, "job-document-names");
        remove_attr(msg, "job-document-formats");
        return;
    }
    upsert_n(
        msg,
        "job-document-files",
        tags::MIMETYPE,
        files
            .iter()
            .map(|f| Value::MimeMediaType(Text::from(f.filetype.as_str())))
            .collect(),
    );
    upsert_n(
        msg,
        "job-document-numbers",
        tags::INTEGER,
        files
            .iter()
            .map(|f| Value::Integer(i32::try_from(f.num).unwrap_or(i32::MAX)))
            .collect(),
    );
    upsert_n(
        msg,
        "job-document-sizes",
        tags::TEXT,
        files
            .iter()
            .map(|f| Value::Text(Text::from(f.size.to_string())))
            .collect(),
    );
    upsert_n(
        msg,
        "job-document-names",
        tags::NAME,
        files
            .iter()
            .map(|f| Value::Name(Text::from(f.name.as_str())))
            .collect(),
    );
    upsert_n(
        msg,
        "job-document-formats",
        tags::MIMETYPE,
        files
            .iter()
            .map(|f| Value::MimeMediaType(Text::from(f.format.as_str())))
            .collect(),
    );
}

fn load_files_attrs(msg: &IppMessage, path: &Path, id: i32) -> Vec<JobFile> {
    let filetypes = find_all(msg, "job-document-files");
    let numbers = find_all(msg, "job-document-numbers");
    let sizes = find_all(msg, "job-document-sizes");
    let names = find_all(msg, "job-document-names");
    let formats = find_all(msg, "job-document-formats");

    filetypes
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let num = numbers
                .get(i)
                .and_then(|nv| match nv {
                    Value::Integer(n) | Value::Enum(n) => u32::try_from(*n).ok(),
                    _ => None,
                })
                .unwrap_or_else(|| u32::try_from(i).unwrap_or(0) + 1);
            let filetype = value_to_string(v).unwrap_or_else(|| "application/octet-stream".into());
            let size = sizes
                .get(i)
                .and_then(|sv| match sv {
                    Value::Integer(n) => u64::try_from(*n).ok(),
                    other => value_to_string(other).and_then(|s| s.parse::<u64>().ok()),
                })
                .unwrap_or_else(|| {
                    path.parent()
                        .and_then(|root| fs::metadata(Job::data_path(root, id, num)).ok())
                        .map_or(0, |m| m.len())
                });
            let name = names
                .get(i)
                .and_then(|nv| value_to_string(nv))
                .unwrap_or_default();
            let format = formats
                .get(i)
                .and_then(|fv| value_to_string(fv))
                .unwrap_or_else(|| filetype.clone());
            JobFile {
                num,
                filetype,
                size,
                name,
                format,
            }
        })
        .collect()
}

/// In-memory job table keyed by id (`cupsd_jobs` analogue).
#[derive(Debug, Default)]
pub struct Jobs {
    pub by_id: BTreeMap<i32, Job>,
    next_id: i32,
}

impl Jobs {
    /// Scan `RequestRoot` for `c<id>` control files and rebuild the table.
    ///
    /// Supports variable-length numeric `c<id>` filenames (including IDs
    /// at or above 100,000 such as `c100000`) and recovers interrupted
    /// `Processing` jobs back to `Pending` using [`CrashRecoveryPolicy::Requeue`].
    #[must_use]
    pub fn load_all(root: &Path) -> Self {
        Self::load_all_with_policy(root, CrashRecoveryPolicy::Requeue)
    }

    /// Scan `RequestRoot` for `c<id>` control files with an explicit
    /// [`CrashRecoveryPolicy`].
    #[must_use]
    pub fn load_all_with_policy(root: &Path, policy: CrashRecoveryPolicy) -> Self {
        let mut j = Jobs::default();
        let Ok(rd) = fs::read_dir(root) else {
            j.next_id = 1;
            return j;
        };
        let mut max = 0i32;
        for e in rd.flatten() {
            let p = e.path();
            let n = e.file_name();
            let Some(name_str) = n.to_str() else {
                continue;
            };
            // BUG-85: Track max ID from ALL `c<id>` and `d<id>-*` filenames even
            // if a control file is corrupt so `next_id` never collides with
            // existing spool files on disk.
            if let Some(cid) = parse_control_filename(name_str) {
                max = max.max(cid);
                if let Ok(mut job) = Job::load(&p) {
                    if job.state == JobState::Processing && job.backend_pid.is_none() {
                        recover_job(&mut job, policy);
                        let _ = job.save(root);
                    }
                    max = max.max(job.id);
                    j.by_id.insert(job.id, job);
                }
            } else if let Some(did) = parse_data_filename(name_str) {
                max = max.max(did);
            }
        }
        j.next_id = if max == 0 { 1 } else { advance_id(max) };
        j
    }

    /// Recover any in-memory jobs currently in `Processing` state with no
    /// running `backend_pid`. Returns the recovered job IDs.
    pub fn recover_crashed(
        &mut self,
        root: Option<&Path>,
        policy: CrashRecoveryPolicy,
    ) -> Vec<i32> {
        let mut recovered = Vec::new();
        for job in self.by_id.values_mut() {
            if job.state == JobState::Processing && job.backend_pid.is_none() {
                recover_job(job, policy);
                if let Some(dir) = root {
                    let _ = job.save(dir);
                }
                recovered.push(job.id);
            }
        }
        recovered
    }

    /// Next job-id that will be allocated (at least 1).
    #[must_use]
    pub fn next_id(&self) -> i32 {
        self.next_id.max(1)
    }

    /// Fallibly allocate an unused job-id in `1..=i32::MAX`, wrapping around
    /// to `1` after `i32::MAX` and probing for an unoccupied slot (`BUG-87`).
    pub fn try_alloc_id(&mut self) -> io::Result<i32> {
        let start = self.next_id.max(1);
        let mut candidate = start;
        loop {
            if !self.by_id.contains_key(&candidate) {
                self.next_id = advance_id(candidate);
                return Ok(candidate);
            }
            candidate = advance_id(candidate);
            if candidate == start {
                return Err(io::Error::other("all job IDs (1..=i32::MAX) are in use"));
            }
        }
    }

    /// Allocate the next unused job-id (`cupsdNextJobId`), wrapping cleanly past
    /// `i32::MAX` without overwriting active jobs (`BUG-87`).
    pub fn alloc_id(&mut self) -> i32 {
        self.try_alloc_id()
            .expect("all job IDs (1..=i32::MAX) are in use")
    }

    /// Insert and persist a job.
    pub fn add(&mut self, root: &Path, job: Job) -> io::Result<i32> {
        let id = job.id;
        job.save(root)?;
        if id >= self.next_id {
            self.next_id = advance_id(id);
        }
        self.by_id.insert(id, job);
        Ok(id)
    }

    /// Ensure a specific job's full IPP `attrs` are loaded from `c<id>` (`BUG-35`).
    pub fn ensure_attrs_loaded(&mut self, root: &Path, id: i32) -> io::Result<()> {
        if let Some(job) = self.by_id.get_mut(&id) {
            job.ensure_attrs_loaded(root)?;
        }
        Ok(())
    }

    /// Persist an existing job's current state.
    pub fn save(&self, root: &Path, id: i32) -> io::Result<()> {
        if let Some(j) = self.by_id.get(&id) {
            j.save(root)
        } else {
            Ok(())
        }
    }

    /// Remove a job + its spool files (`cupsdDeleteJob`).
    pub fn remove(&mut self, root: &Path, id: i32) -> io::Result<()> {
        if let Some(j) = self.by_id.remove(&id) {
            for f in &j.files {
                let _ = fs::remove_file(Job::data_path(root, id, f.num));
            }
            let _ = fs::remove_file(Job::control_path(root, id));
        }
        Ok(())
    }

    #[must_use]
    pub fn get(&self, id: i32) -> Option<&Job> {
        self.by_id.get(&id)
    }

    pub fn get_mut(&mut self, id: i32) -> Option<&mut Job> {
        self.by_id.get_mut(&id)
    }

    /// Jobs targeting a printer.
    pub fn for_printer<'a>(&'a self, dest: &'a str) -> impl Iterator<Item = &'a Job> + 'a {
        self.by_id.values().filter(move |j| j.dest == dest)
    }

    /// Active (non-final) jobs in submission order.
    pub fn active(&self) -> impl Iterator<Item = &Job> {
        self.by_id.values().filter(|j| !j.state.is_final())
    }

    /// All jobs, mutable (bulk ops like Cancel-My-Jobs / Purge-Jobs).
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut Job> {
        self.by_id.values_mut()
    }

    /// Every job id currently tracked.
    #[must_use]
    pub fn ids(&self) -> Vec<i32> {
        self.by_id.keys().copied().collect()
    }

    /// Serialize a fast-boot `job.cache` index (CUPS `cupsdSaveJobCache` analogue).
    #[must_use]
    pub fn encode_cache(&self) -> Vec<u8> {
        let mut out = String::new();
        out.push_str("# Job cache file for CUPS v2.5-rust\n");
        out.push_str("# Written by cupsd\n");
        let _ = writeln!(out, "NextJobId {}", self.next_id());
        for job in self.by_id.values() {
            let _ = writeln!(out, "<Job {}>", job.id);
            let _ = writeln!(out, "State {}", job.state as i32);
            let _ = writeln!(out, "Priority {}", job.priority);
            let _ = writeln!(out, "Username {}", esc_cache(&job.username));
            if !job.originating_host.is_empty() {
                let _ = writeln!(out, "OriginatingHost {}", esc_cache(&job.originating_host));
            }
            let _ = writeln!(out, "Destination {}", esc_cache(&job.dest));
            let _ = writeln!(out, "Title {}", esc_cache(&job.title));
            let _ = writeln!(out, "Format {}", esc_cache(&job.format));
            let _ = writeln!(out, "Copies {}", job.copies);
            let _ = writeln!(out, "Created {}", job.created_at);
            if let Some(t) = job.processing_at {
                let _ = writeln!(out, "Processing {t}");
            }
            if let Some(t) = job.completed_at {
                let _ = writeln!(out, "Completed {t}");
            }
            let _ = writeln!(out, "UUID {}", esc_cache(&job.job_uuid));
            if let Some(ref hold) = job.hold_until {
                let _ = writeln!(out, "HoldUntil {}", esc_cache(hold));
            }
            for r in &job.reasons {
                let _ = writeln!(out, "Reason {}", esc_cache(r));
            }
            for (k, v) in &job.options {
                let _ = writeln!(out, "Option {}", esc_cache(&encode_option_pair(k, v)));
            }
            for f in &job.files {
                let _ = writeln!(
                    out,
                    "File {}\t{}\t{}\t{}\t{}",
                    f.num,
                    f.size,
                    esc_cache(&f.filetype),
                    esc_cache(&f.format),
                    esc_cache(&f.name),
                );
            }
            out.push_str("</Job>\n");
        }
        out.into_bytes()
    }

    /// Atomically write `job.cache` with mode `0600`.
    pub fn save_cache(&self, cache_path: &Path) -> io::Result<()> {
        self.save_cache_with_mode(cache_path, CACHE_FILE_MODE)
    }

    /// Atomically write `job.cache` with an explicit permission mode.
    pub fn save_cache_with_mode(&self, cache_path: &Path, mode: u32) -> io::Result<()> {
        write_atomic(cache_path, &self.encode_cache(), mode)
    }

    /// Load jobs from a `job.cache` file (applying crash recovery).
    pub fn load_cache(cache_path: &Path, policy: CrashRecoveryPolicy) -> io::Result<Self> {
        Self::load_cache_with_recovered(cache_path, policy).map(|(jobs, _)| jobs)
    }

    fn load_cache_with_recovered(
        cache_path: &Path,
        policy: CrashRecoveryPolicy,
    ) -> io::Result<(Self, Vec<i32>)> {
        let bytes = sys::read_file_nofollow_bounded(cache_path, MAX_CONTROL_FILE_BYTES)?;
        Self::decode_cache_with_recovered(io::Cursor::new(bytes), policy)
    }

    /// Parse `job.cache` from any buffered reader.
    pub fn decode_cache<R: BufRead>(r: R, policy: CrashRecoveryPolicy) -> io::Result<Self> {
        Self::decode_cache_with_recovered(r, policy).map(|(jobs, _)| jobs)
    }

    fn decode_cache_with_recovered<R: BufRead>(
        r: R,
        policy: CrashRecoveryPolicy,
    ) -> io::Result<(Self, Vec<i32>)> {
        let mut jobs = Self::default();
        let mut recovered = Vec::new();
        let mut cur: Option<Job> = None;
        let mut saw_next_id = false;
        let mut max_id = 0i32;

        for line_res in r.lines() {
            let line = line_res?;
            // BUG-34: Strip ONLY line-ending `\r`/`\n`, NOT trailing spaces or tabs!
            let raw = line.trim_end_matches(['\r', '\n']);
            let structural = raw.trim();
            if structural.is_empty() || structural.starts_with('#') {
                continue;
            }
            if cur.is_none() {
                if let Some(rest) = structural.strip_prefix("NextJobId ") {
                    let parsed: i32 = rest
                        .trim()
                        .parse()
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad NextJobId"))?;
                    if parsed < 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "NextJobId must be >= 1",
                        ));
                    }
                    jobs.next_id = parsed;
                    saw_next_id = true;
                } else if let Some(rest) = structural.strip_prefix("<Job ") {
                    let id_str = rest.strip_suffix('>').ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "unclosed <Job")
                    })?;
                    let id: i32 = id_str
                        .trim()
                        .parse()
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad job id"))?;
                    if id <= 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "job id must be > 0",
                        ));
                    }
                    let mut job = Job::try_new(id, "", "anonymous")?;
                    job.reasons.clear();
                    job.attrs_loaded = false;
                    cur = Some(job);
                } else if structural == "</Job>" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "stray </Job> tag",
                    ));
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected directive outside <Job>",
                    ));
                }
            } else if structural == "</Job>" {
                let mut job = cur.take().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "stray </Job> tag")
                })?;
                if job.state == JobState::Processing && job.backend_pid.is_none() {
                    recover_job(&mut job, policy);
                    recovered.push(job.id);
                }
                max_id = max_id.max(job.id);
                jobs.by_id.insert(job.id, job);
            } else if structural.starts_with("<Job ") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "nested <Job> block",
                ));
            } else if let Some(job) = cur.as_mut() {
                // Pass `raw` untouched (preserving trailing tabs for empty `document-name`
                // and trailing spaces in string fields per `BUG-34`).
                apply_cache_directive(job, raw)?;
            }
        }

        if cur.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unterminated <Job> block",
            ));
        }
        if !saw_next_id && jobs.by_id.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty job.cache",
            ));
        }
        if max_id == i32::MAX {
            if !saw_next_id || jobs.by_id.contains_key(&jobs.next_id) {
                jobs.next_id = advance_id(max_id);
            }
        } else {
            jobs.next_id = jobs.next_id.max(max_id + 1).max(1);
        }
        Ok((jobs, recovered))
    }

    /// Fast-boot loader: loads `cache_path` when it exists, is valid, and is
    /// strictly fresher than `root`; otherwise falls back cleanly to scanning `c*`
    /// control files in `root`.
    ///
    /// Reloads full `c<id>` IPP `job.attrs` for all non-final and recovered jobs
    /// (`BUG-35`) while leaving final jobs fast-booted with lazy-preserve on `save()`.
    #[must_use]
    pub fn load_with_cache(root: &Path, cache_path: &Path, policy: CrashRecoveryPolicy) -> Self {
        if cache_is_fresh(root, cache_path) {
            if let Ok((mut cached, recovered_ids)) =
                Self::load_cache_with_recovered(cache_path, policy)
            {
                // For jobs actually transitioned from Processing during crash
                // recovery, reload the full `c<id>` control file when present so
                // client `job.attrs` are preserved before saving recovered state.
                for id in &recovered_ids {
                    let cpath = Job::control_path(root, *id);
                    if let Ok(mut full) = Job::load(&cpath) {
                        recover_job(&mut full, policy);
                        let _ = full.save(root);
                        cached.by_id.insert(*id, full);
                    } else if let Some(job) = cached.by_id.get(id) {
                        let _ = job.save(root);
                    }
                }
                // BUG-35: Reload `c<id>` client `job.attrs` for ALL remaining
                // non-final jobs (Pending, PendingHeld, ProcessingStopped) so
                // client attributes are immediately available in memory and never
                // erased on subsequent `job.save(root)`.
                for job in cached.by_id.values_mut() {
                    if !job.attrs_loaded && !job.state.is_final() {
                        let _ = job.ensure_attrs_loaded(root);
                    }
                }
                return cached;
            }
        }
        Self::load_all_with_policy(root, policy)
    }
}

fn cache_is_fresh(root: &Path, cache_path: &Path) -> bool {
    let Ok(cache_meta) = fs::symlink_metadata(cache_path) else {
        return false;
    };
    if !cache_meta.file_type().is_file() {
        return false;
    }
    let Ok(cache_mtime) = cache_meta.modified() else {
        return false;
    };
    // BUG-86: Fail closed when `root` cannot be stat'd, and require strict
    // `cache_mtime > root_mtime` so same-tick spool changes never load stale cache.
    let Ok(root_mtime) = fs::metadata(root).and_then(|m| m.modified()) else {
        return false;
    };
    cache_mtime > root_mtime
}

fn advance_id(id: i32) -> i32 {
    if (1..i32::MAX).contains(&id) {
        id + 1
    } else {
        1
    }
}

fn apply_cache_directive(job: &mut Job, line: &str) -> io::Result<()> {
    let (key, val) = line.split_once(' ').unwrap_or((line, ""));
    match key {
        "State" => {
            let s: i32 = val
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad State"))?;
            job.state = JobState::from_i32(s)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown JobState"))?;
        }
        "Priority" => {
            job.priority = val
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad Priority"))?;
        }
        "Username" => job.username = unesc_cache(val),
        "OriginatingHost" => job.originating_host = unesc_cache(val),
        "Destination" => job.dest = unesc_cache(val),
        "Title" => job.title = unesc_cache(val),
        "Format" => job.format = unesc_cache(val),
        "Copies" => {
            job.copies = val
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad Copies"))?;
        }
        "Created" => {
            job.created_at = val
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad Created"))?;
        }
        "Processing" => {
            job.processing_at = Some(
                val.parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad Processing"))?,
            );
        }
        "Completed" => {
            job.completed_at = Some(
                val.parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad Completed"))?,
            );
        }
        "UUID" => job.job_uuid = unesc_cache(val),
        "HoldUntil" => job.hold_until = Some(unesc_cache(val)),
        "Reason" => job.reasons.push(unesc_cache(val)),
        "Option" => {
            let decoded = unesc_cache(val);
            if let Some((k, v)) = decode_option_pair(&decoded) {
                job.options.insert(k, v);
            }
        }
        "File" => {
            let mut parts = val.splitn(5, '\t');
            let (Some(num_s), Some(size_s), Some(ft), Some(fmt), Some(name)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad File entry"));
            };
            let num = num_s
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad File num"))?;
            let size = size_s
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad File size"))?;
            job.files.push(JobFile {
                num,
                size,
                filetype: unesc_cache(ft),
                format: unesc_cache(fmt),
                name: unesc_cache(name),
            });
        }
        _ => {}
    }
    Ok(())
}

fn recover_job(job: &mut Job, policy: CrashRecoveryPolicy) {
    job.backend_pid = None;
    job.reasons
        .retain(|r| r != "job-printing" && r != "processing-to-stop-point");
    match policy {
        CrashRecoveryPolicy::Requeue => {
            job.state = JobState::Pending;
            job.processing_at = None;
            if !job.reasons.iter().any(|r| r == "job-restartable") {
                job.reasons.push("job-restartable".into());
            }
        }
        CrashRecoveryPolicy::Abort => {
            job.state = JobState::Aborted;
            job.completed_at = Some(now());
            if !job.reasons.iter().any(|r| r == "aborted-by-system") {
                job.reasons.push("aborted-by-system".into());
            }
        }
    }
}

/// Parse a spool control filename `c<digits>` (any positive digit width,
/// e.g. `c00001`, `c99999`, `c100000`, `c1234567`).
fn parse_control_filename(name: &str) -> Option<i32> {
    let digits = name.strip_prefix('c')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id = digits.parse::<i32>().ok()?;
    (id > 0).then_some(id)
}

/// Parse a spool data filename `d<id>-<docnum>` (any positive digit width)
/// so orphaned data files also advance `next_id` on startup (`BUG-85`).
fn parse_data_filename(name: &str) -> Option<i32> {
    let rest = name.strip_prefix('d')?;
    let (id_digits, doc_digits) = rest.split_once('-')?;
    if id_digits.is_empty()
        || doc_digits.is_empty()
        || !id_digits.bytes().all(|b| b.is_ascii_digit())
        || !doc_digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let id = id_digits.parse::<i32>().ok()?;
    (id > 0).then_some(id)
}

// ---------- hardened atomic file I/O ----------

/// Atomically write `data` to `path` via a CSPRNG-named temp file pinned inside
/// the parent directory with `O_CREAT | O_EXCL | O_NOFOLLOW` and `mode`, then
/// `fchmod`, `fsync`, `renameat`, and parent-directory `fsync`.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    sys::atomic_write_secure(path, data, mode, true)
}

// ---------- RFC 4122 UUID v4 ----------

/// Generate a valid RFC 4122 version 4 UUID using OS CSPRNG via `yindle_sys::fill_random`
/// (`getrandom` / `getentropy`, zero FDs opened per call, `BUG-88`).
///
/// Call [`try_uuid_v4`] for fallible error handling.
#[must_use]
pub fn uuid_v4() -> String {
    try_uuid_v4().expect("OS CSPRNG unavailable for UUID v4 generation")
}

/// Fallible RFC 4122 version 4 UUID generation backed strictly by
/// `yindle_sys::fill_random` (zero FDs opened per call, `BUG-88`).
pub fn try_uuid_v4() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    sys::fill_random(&mut bytes)?;
    Ok(format_uuid_v4(bytes))
}

fn format_uuid_v4(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant 1
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

// ---------- escaping & option helpers ----------

fn encode_option_pair(k: &str, v: &str) -> String {
    let mut out = String::with_capacity(k.len() + v.len() + 1);
    for c in k.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            c => out.push(c),
        }
    }
    out.push('=');
    out.push_str(v);
    out
}

fn decode_option_pair(s: &str) -> Option<(String, String)> {
    let mut key = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let next = chars.next()?;
                key.push(next);
            }
            '=' => {
                return Some((key, chars.as_str().to_string()));
            }
            c => key.push(c),
        }
    }
    None
}

fn esc_cache(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn unesc_cache(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

// ---------- attribute helpers ----------

fn value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::Text(t)
        | Value::Name(t)
        | Value::Keyword(t)
        | Value::Uri(t)
        | Value::UriScheme(t)
        | Value::MimeMediaType(t)
        | Value::Charset(t)
        | Value::NaturalLanguage(t) => Some(t.to_string()),
        _ => None,
    }
}

fn find<'a>(msg: &'a IppMessage, name: &str) -> Option<&'a Value> {
    msg.groups
        .iter()
        .flat_map(|g| &g.attributes)
        .find(|a| a.name == name)
        .and_then(|a| a.values.first())
}

fn find_all<'a>(msg: &'a IppMessage, name: &str) -> Vec<&'a Value> {
    msg.groups
        .iter()
        .flat_map(|g| &g.attributes)
        .find(|a| a.name == name)
        .map(|a| a.values.iter().collect())
        .unwrap_or_default()
}

fn remove_attr(msg: &mut IppMessage, name: &str) {
    let g = msg.group_mut(tags::JOB);
    g.attributes.retain(|a| a.name != name);
}

fn upsert(msg: &mut IppMessage, name: &str, tag: u8, v: Value) {
    upsert_n(msg, name, tag, vec![v]);
}

/// Update `name` in-place and remove any duplicate entries with the same name (`BUG-116`).
fn upsert_n(msg: &mut IppMessage, name: &str, tag: u8, vs: Vec<Value>) {
    let g = msg.group_mut(tags::JOB);
    let mut updated = false;
    g.attributes.retain_mut(|a| {
        if a.name != name {
            return true;
        }
        if updated {
            false
        } else {
            a.tag = tag;
            a.values.clone_from(&vs);
            updated = true;
            true
        }
    });
    if !updated {
        g.attributes.push(Attribute::new(name, tag, vs));
    }
}

#[must_use]
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let id = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "yindle-job-test-{}-{}-{id}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn job_state_conversions_and_names() {
        let cases = [
            (3, JobState::Pending, "pending", false),
            (4, JobState::PendingHeld, "pending-held", false),
            (5, JobState::Processing, "processing", false),
            (6, JobState::ProcessingStopped, "processing-stopped", false),
            (7, JobState::Canceled, "canceled", true),
            (8, JobState::Aborted, "aborted", true),
            (9, JobState::Completed, "completed", true),
        ];
        for (code, st, name, is_final) in cases {
            assert_eq!(JobState::from_i32(code), Some(st));
            assert_eq!(st.name(), name);
            assert_eq!(st.is_final(), is_final);
        }
        assert_eq!(JobState::from_i32(0), None);
        assert_eq!(JobState::from_i32(2), None);
        assert_eq!(JobState::from_i32(10), None);
    }

    #[test]
    fn uuid_v4_valid_and_unique() {
        let mut seen = HashSet::new();
        for _ in 0..256 {
            let u = uuid_v4();
            assert_eq!(u.len(), 36, "bad len: {u}");
            let b = u.as_bytes();
            assert_eq!(b[8], b'-');
            assert_eq!(b[13], b'-');
            assert_eq!(b[14], b'4', "must be v4: {u}");
            assert_eq!(b[18], b'-');
            assert!(
                matches!(b[19], b'8' | b'9' | b'a' | b'b'),
                "must be RFC 4122 variant: {u}"
            );
            assert_eq!(b[23], b'-');
            assert!(seen.insert(u), "duplicate UUID generated");
        }

        // BUG-88: Fallible try_uuid_v4 & Job::try_new use yindle_sys::fill_random (zero FDs).
        assert_eq!(try_uuid_v4().unwrap().len(), 36);
        let j = Job::try_new(1, "p1", "alice").expect("try_new");
        assert!(j.job_uuid.starts_with("urn:uuid:"));
    }

    #[test]
    fn save_load_roundtrip_full_metadata_and_integer_job_id() {
        let dir = temp_dir("roundtrip");
        let mut job = Job::new(42, "office-laser", "alice");
        job.state = JobState::PendingHeld;
        job.priority = 75;
        job.copies = 3;
        job.title = "Quarterly Report".into();
        job.format = "application/pdf".into();
        job.reasons = vec!["job-hold-until-specified".into(), "job-incoming".into()];
        job.hold_until = Some("indefinite".into());
        job.processing_at = Some(1_700_000_100);
        job.completed_at = Some(1_700_000_200);
        job.options
            .insert("sides".into(), "two-sided-long-edge".into());
        job.options
            .insert("media".into(), "na_letter_8.5x11in".into());
        job.options.insert("k=with\\eq".into(), "val=1".into());
        job.files.push(JobFile {
            num: 1,
            filetype: "application/pdf".into(),
            size: 123_456_789_012,
            name: "report.pdf".into(),
            format: "application/pdf".into(),
        });
        job.files.push(JobFile {
            num: 2,
            filetype: "text/plain".into(),
            size: 512,
            name: "cover sheet.txt".into(),
            format: "application/octet-stream".into(),
        });

        job.save(&dir).unwrap();

        // Verify control file mode is 0600 and job-id is encoded as tags::INTEGER.
        let cpath = Job::control_path(&dir, 42);
        #[cfg(unix)]
        {
            let mode = fs::metadata(&cpath).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let raw = fs::read(&cpath).unwrap();
        let (msg, _) = ipp_codec::decode(&raw).unwrap();
        let job_id_attr = msg
            .groups
            .iter()
            .flat_map(|g| &g.attributes)
            .find(|a| a.name == "job-id")
            .unwrap();
        assert_eq!(job_id_attr.tag, tags::INTEGER);
        assert_eq!(job_id_attr.values, vec![Value::Integer(42)]);

        // Reload and verify every field survived verbatim.
        let loaded = Job::load(&cpath).unwrap();
        assert_eq!(loaded.id, 42);
        assert_eq!(loaded.state, JobState::PendingHeld);
        assert_eq!(loaded.priority, 75);
        assert_eq!(loaded.copies, 3);
        assert_eq!(loaded.username, "alice");
        assert_eq!(loaded.dest, "office-laser");
        assert_eq!(loaded.title, "Quarterly Report");
        assert_eq!(loaded.format, "application/pdf");
        assert_eq!(loaded.job_uuid, job.job_uuid);
        assert!(loaded.job_uuid.starts_with("urn:uuid:"));
        assert_eq!(loaded.hold_until.as_deref(), Some("indefinite"));
        assert_eq!(loaded.reasons, job.reasons);
        assert_eq!(loaded.processing_at, Some(1_700_000_100));
        assert_eq!(loaded.completed_at, Some(1_700_000_200));
        assert_eq!(loaded.options, job.options);
        assert_eq!(loaded.files, job.files);

        // Save again after clearing optional fields — stale attributes must be removed.
        let mut cleared = loaded;
        cleared.reasons.clear();
        cleared.hold_until = None;
        cleared.processing_at = None;
        cleared.completed_at = None;
        cleared.options.clear();
        cleared.files.clear();
        cleared.save(&dir).unwrap();

        let reloaded = Job::load(&cpath).unwrap();
        assert_eq!(reloaded.reasons, Vec::<String>::new());
        assert_eq!(reloaded.hold_until, None);
        assert_eq!(reloaded.processing_at, None);
        assert_eq!(reloaded.completed_at, None);
        assert!(reloaded.options.is_empty());
        assert_eq!(reloaded.files, Vec::<JobFile>::new());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_legacy_control_file_with_enum_job_id_and_missing_file_metadata() {
        let dir = temp_dir("legacy");
        let data_path = Job::write_data_file(&dir, 7, 1, b"hello spool").unwrap();
        #[cfg(unix)]
        {
            let mode = fs::metadata(&data_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let mut msg = IppMessage::new(ipp_codec::ops::op::PRINT_JOB);
        let g = msg.group_mut(tags::JOB);
        g.attributes
            .push(Attribute::new("job-id", tags::ENUM, vec![Value::Enum(7)]));
        g.attributes.push(Attribute::new(
            "job-state",
            tags::ENUM,
            vec![Value::Enum(JobState::Pending as i32)],
        ));
        g.attributes.push(Attribute::new(
            "job-printer-uri",
            tags::URI,
            vec![Value::Uri(Text::from("ipp://localhost/printers/lp0"))],
        ));
        g.attributes.push(Attribute::new(
            "job-document-files",
            tags::MIMETYPE,
            vec![Value::MimeMediaType(Text::from("text/plain"))],
        ));
        let bytes = ipp_codec::encode(&msg).unwrap();
        let cpath = Job::control_path(&dir, 7);
        fs::write(&cpath, bytes).unwrap();

        let loaded = Job::load(&cpath).unwrap();
        assert_eq!(loaded.id, 7);
        assert_eq!(loaded.dest, "lp0");
        assert_eq!(loaded.files.len(), 1);
        assert_eq!(loaded.files[0].num, 1);
        assert_eq!(loaded.files[0].filetype, "text/plain");
        assert_eq!(loaded.files[0].format, "text/plain");
        assert_eq!(loaded.files[0].size, 11); // stat'd from d00007-001!
        assert!(loaded.job_uuid.starts_with("urn:uuid:"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_all_supports_job_ids_above_99999() {
        let dir = temp_dir("high-ids");
        for id in [1, 99_999, 100_000, 1_234_567] {
            let job = Job::new(id, "p1", "bob");
            job.save(&dir).unwrap();
        }
        // Stray non-control files must be ignored.
        fs::write(dir.join("d00001-001"), b"payload").unwrap();
        fs::write(dir.join("c00001.tmp"), b"garbage").unwrap();
        fs::write(dir.join("cnotdigits"), b"garbage").unwrap();
        fs::write(dir.join("c0"), b"garbage").unwrap();

        let mut jobs = Jobs::load_all(&dir);
        assert_eq!(jobs.ids(), vec![1, 99_999, 100_000, 1_234_567]);
        assert_eq!(jobs.next_id(), 1_234_568);
        assert_eq!(jobs.alloc_id(), 1_234_568);
        assert_eq!(jobs.alloc_id(), 1_234_569);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_recovery_transitions_processing_jobs_without_pid() {
        let dir = temp_dir("crash-recovery");
        let mut j1 = Job::new(1, "p1", "alice");
        j1.state = JobState::Processing;
        j1.processing_at = Some(1_700_000_000);
        j1.reasons = vec!["job-printing".into()];
        j1.save(&dir).unwrap();

        let mut j2 = Job::new(2, "p1", "bob");
        j2.state = JobState::Completed;
        j2.save(&dir).unwrap();

        // Default load_all uses CrashRecoveryPolicy::Requeue.
        let jobs = Jobs::load_all(&dir);
        let r1 = jobs.get(1).unwrap();
        assert_eq!(r1.state, JobState::Pending);
        assert_eq!(r1.processing_at, None);
        assert!(!r1.reasons.iter().any(|r| r == "job-printing"));
        assert!(r1.reasons.iter().any(|r| r == "job-restartable"));
        // Completed job untouched.
        assert_eq!(jobs.get(2).unwrap().state, JobState::Completed);

        // Also test CrashRecoveryPolicy::Abort.
        let mut j3 = Job::new(3, "p1", "carol");
        j3.state = JobState::Processing;
        j3.reasons = vec!["job-printing".into()];
        j3.save(&dir).unwrap();

        let jobs_abort = Jobs::load_all_with_policy(&dir, CrashRecoveryPolicy::Abort);
        let r3 = jobs_abort.get(3).unwrap();
        assert_eq!(r3.state, JobState::Aborted);
        assert!(r3.completed_at.is_some());
        assert!(r3.reasons.iter().any(|r| r == "aborted-by-system"));

        // Also test explicit recover_crashed on in-memory table (skips jobs with live PID).
        let mut table = Jobs::default();
        let mut live = Job::new(10, "p1", "u");
        live.state = JobState::Processing;
        live.backend_pid = Some(9999);
        let mut orphaned = Job::new(11, "p1", "u");
        orphaned.state = JobState::Processing;
        table.add(&dir, live).unwrap();
        table.add(&dir, orphaned).unwrap();
        let rec = table.recover_crashed(Some(&dir), CrashRecoveryPolicy::Requeue);
        assert_eq!(rec, vec![11]);
        assert_eq!(table.get(10).unwrap().state, JobState::Processing);
        assert_eq!(table.get(11).unwrap().state, JobState::Pending);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn jobs_table_crud_and_iterators() {
        let dir = temp_dir("crud");
        let mut jobs = Jobs::load_all(&dir.join("nonexistent"));
        assert_eq!(jobs.next_id(), 1);

        let id1 = jobs.alloc_id();
        let mut j1 = Job::new(id1, "p1", "alice");
        Job::write_data_file(&dir, id1, 1, b"doc1").unwrap();
        j1.files.push(JobFile {
            num: 1,
            filetype: "text/plain".into(),
            size: 4,
            name: "a.txt".into(),
            format: "text/plain".into(),
        });
        jobs.add(&dir, j1).unwrap();

        let id2 = jobs.alloc_id();
        let mut j2 = Job::new(id2, "p2", "bob");
        j2.state = JobState::Completed;
        jobs.add(&dir, j2).unwrap();

        assert_eq!(jobs.for_printer("p1").count(), 1);
        assert_eq!(jobs.active().count(), 1);
        for j in jobs.values_mut() {
            j.priority = 60;
        }
        assert_eq!(jobs.get_mut(id1).unwrap().priority, 60);
        jobs.save(&dir, id1).unwrap();
        jobs.save(&dir, 9999).unwrap(); // missing id is a no-op

        jobs.remove(&dir, id1).unwrap();
        assert!(jobs.get(id1).is_none());
        assert!(!Job::control_path(&dir, id1).exists());
        assert!(!Job::data_path(&dir, id1, 1).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn job_cache_roundtrip_and_fallback() {
        let dir = temp_dir("cache");
        let cache_dir = temp_dir("cache-meta");
        let cache_path = cache_dir.join("job.cache");

        let mut jobs = Jobs::default();
        let mut j1 = Job::new(100_005, "p1", "alice\\bob");
        j1.title = "line1\nline2\ttab\rcr".into();
        j1.state = JobState::Processing;
        j1.processing_at = Some(1_700_000_050);
        j1.completed_at = Some(1_700_000_099);
        j1.hold_until = Some("night".into());
        j1.options.insert("copies".into(), "2".into());
        j1.attrs.push(Attribute::new(
            "media-source",
            tags::KEYWORD,
            vec![Value::Keyword(Text::from("tray-2"))],
        ));
        j1.files.push(JobFile {
            num: 1,
            filetype: "application/pdf".into(),
            size: 2048,
            name: "my\tfile.pdf".into(),
            format: "application/pdf".into(),
        });
        jobs.add(&dir, j1).unwrap();

        // Pre-existing Aborted job with custom attrs must NOT be rewritten on load_with_cache.
        let mut j2 = Job::new(100_006, "p1", "carol");
        j2.state = JobState::Aborted;
        j2.attrs.push(Attribute::new(
            "output-bin",
            tags::KEYWORD,
            vec![Value::Keyword(Text::from("top"))],
        ));
        jobs.add(&dir, j2).unwrap();
        let aborted_cpath = Job::control_path(&dir, 100_006);
        let aborted_bytes_before = fs::read(&aborted_cpath).unwrap();

        jobs.save_cache(&cache_path).unwrap();

        #[cfg(unix)]
        {
            let mode = fs::metadata(&cache_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Fast-boot via cache recovers Processing -> Pending and preserves all metadata & job.attrs!
        let loaded = Jobs::load_with_cache(&dir, &cache_path, CrashRecoveryPolicy::Requeue);
        assert_eq!(loaded.next_id(), 100_007);
        let lj = loaded.get(100_005).unwrap();
        assert_eq!(lj.state, JobState::Pending);
        assert_eq!(lj.username, "alice\\bob");
        assert_eq!(lj.title, "line1\nline2\ttab\rcr");
        assert_eq!(lj.hold_until.as_deref(), Some("night"));
        assert_eq!(lj.options.get("copies").map(String::as_str), Some("2"));
        assert_eq!(lj.files.len(), 1);
        assert_eq!(lj.files[0].name, "my\tfile.pdf");
        assert_eq!(lj.files[0].size, 2048);
        assert!(
            lj.attrs.iter().any(|a| a.name == "media-source"),
            "job.attrs must survive load_with_cache crash recovery"
        );
        // Verify on-disk c100005 also kept media-source and updated state to Pending.
        let disk_j1 = Job::load(&Job::control_path(&dir, 100_005)).unwrap();
        assert_eq!(disk_j1.state, JobState::Pending);
        assert!(disk_j1.attrs.iter().any(|a| a.name == "media-source"));
        // Verify pre-existing Aborted job control file was untouched (exact bytes & output-bin kept).
        assert_eq!(fs::read(&aborted_cpath).unwrap(), aborted_bytes_before);

        // Corrupt cache falls back cleanly to scanning c* files.
        fs::write(&cache_path, b"not valid cache\n").unwrap();
        let fallback = Jobs::load_with_cache(&dir, &cache_path, CrashRecoveryPolicy::Requeue);
        assert!(fallback.get(100_005).is_some());

        // Missing cache also falls back cleanly.
        let _ = fs::remove_file(&cache_path);
        let fallback2 = Jobs::load_with_cache(&dir, &cache_path, CrashRecoveryPolicy::Requeue);
        assert!(fallback2.get(100_005).is_some());

        // Exercise invalid cache parse branches (including id <= 0).
        for bad in [
            "NextJobId 0\n",
            "NextJobId nope\n",
            "<Job 0>\n</Job>\n",
            "<Job -5>\n</Job>\n",
            "<Job 1>\n<Job 2>\n</Job>\n",
            "<Job 1\n</Job>\n",
            "<Job abc>\n</Job>\n",
            "</Job>\n",
            "StrayDirective foo\n",
            "<Job 1>\n",
            "# empty\n",
            "<Job 1>\nState 99\n</Job>\n",
            "<Job 1>\nState bad\n</Job>\n",
            "<Job 1>\nPriority bad\n</Job>\n",
            "<Job 1>\nCopies bad\n</Job>\n",
            "<Job 1>\nCreated bad\n</Job>\n",
            "<Job 1>\nProcessing bad\n</Job>\n",
            "<Job 1>\nCompleted bad\n</Job>\n",
            "<Job 1>\nFile 1\t2\n</Job>\n",
            "<Job 1>\nFile bad\t2\ta\tb\tc\n</Job>\n",
            "<Job 1>\nFile 1\tbad\ta\tb\tc\n</Job>\n",
        ] {
            assert!(
                Jobs::decode_cache(
                    io::Cursor::new(bad.as_bytes()),
                    CrashRecoveryPolicy::Requeue
                )
                .is_err(),
                "expected error for cache input: {bad:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&cache_dir);
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_rejects_symlinks_on_load() {
        use std::os::unix::fs::symlink;
        let dir = temp_dir("symlink");
        let real = dir.join("real");
        let job = Job::new(1, "p1", "u");
        job.save(&dir).unwrap();
        fs::rename(Job::control_path(&dir, 1), &real).unwrap();
        let link = Job::control_path(&dir, 1);
        symlink(&real, &link).unwrap();

        let err = Job::load(&link).unwrap_err();
        #[cfg(target_os = "linux")]
        assert_eq!(err.raw_os_error(), Some(40)); // ELOOP on Linux
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        assert_eq!(err.raw_os_error(), Some(62)); // ELOOP on macOS/FreeBSD
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
        assert!(err.raw_os_error().is_some());

        // Symlinked cache is also rejected and falls back.
        let cache_link = dir.join("cache_link");
        symlink(&real, &cache_link).unwrap();
        assert!(!cache_is_fresh(&dir, &cache_link));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bug_34_35_68_cache_empty_doc_name_spaces_attrs_and_originating_host() {
        let dir = temp_dir("bug-34-35-68");
        let cache_dir = temp_dir("bug-34-35-68-cache");
        let cache_path = cache_dir.join("job.cache");

        let mut jobs = Jobs::default();
        let mut j1 = Job::new(1, "laser", "alice");
        j1.state = JobState::PendingHeld;
        j1.title = "  padded title   ".into();
        j1.originating_host = "192.0.2.42".into();
        j1.attrs.push(Attribute::new(
            "sides",
            tags::KEYWORD,
            vec![Value::Keyword(Text::from("two-sided-long-edge"))],
        ));
        j1.files.push(JobFile {
            num: 1,
            filetype: "application/pdf".into(),
            size: 1234,
            name: String::new(), // empty document-name produces trailing '\t' in job.cache!
            format: "application/pdf".into(),
        });
        jobs.add(&dir, j1).unwrap();

        // Also a Completed job with custom attrs to test lazy preserve on save().
        let mut j2 = Job::new(2, "laser", "bob");
        j2.state = JobState::Completed;
        j2.originating_host = "2001:db8::9".into();
        j2.attrs.push(Attribute::new(
            "job-billing",
            tags::TEXT,
            vec![Value::Text(Text::from("acct-99"))],
        ));
        jobs.add(&dir, j2).unwrap();

        // Sleep briefly so cache_mtime > root_mtime strictly (BUG-86).
        std::thread::sleep(std::time::Duration::from_millis(20));
        jobs.save_cache(&cache_path).unwrap();

        // BUG-34: Decode succeeds with empty document-name and preserves leading/trailing spaces!
        let decoded = Jobs::load_cache(&cache_path, CrashRecoveryPolicy::Requeue).unwrap();
        let dj1 = decoded.get(1).unwrap();
        assert_eq!(dj1.title, "  padded title   ");
        assert_eq!(dj1.files.len(), 1);
        assert_eq!(dj1.files[0].name, "");
        assert_eq!(dj1.originating_host, "192.0.2.42");
        assert!(!dj1.attrs_loaded);

        // BUG-35 + BUG-68: load_with_cache preserves non-final job.attrs AND originating_host!
        let mut loaded = Jobs::load_with_cache(&dir, &cache_path, CrashRecoveryPolicy::Requeue);
        let lj1 = loaded.get(1).unwrap();
        assert!(lj1.attrs_loaded);
        assert_eq!(lj1.originating_host, "192.0.2.42");
        assert!(lj1.attrs.iter().any(|a| a.name == "sides"));

        // Saving the cache-hydrated Completed job MUST NOT erase its disk `job-billing` attr!
        let lj2 = loaded.get_mut(2).unwrap();
        assert_eq!(lj2.originating_host, "2001:db8::9");
        lj2.priority = 80;
        lj2.save(&dir).unwrap();
        let disk_j2 = Job::load(&Job::control_path(&dir, 2)).unwrap();
        assert_eq!(disk_j2.priority, 80);
        assert_eq!(disk_j2.originating_host, "2001:db8::9");
        assert!(
            disk_j2.attrs.iter().any(|a| a.name == "job-billing"),
            "Completed job.save() must preserve disk client attrs"
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&cache_dir);
    }

    #[test]
    fn bug_85_86_87_116_119_id_validation_cache_fresh_wrap_dedupe_and_fifo() {
        let dir = temp_dir("bug-85-86-87-116-119");

        // BUG-85: Reject non-positive job-id and filename mismatch in Job::load.
        let mut bad_zero = IppMessage::new(ipp_codec::ops::op::PRINT_JOB);
        bad_zero
            .group_mut(tags::JOB)
            .attributes
            .push(Attribute::new(
                "job-id",
                tags::INTEGER,
                vec![Value::Integer(0)],
            ));
        let p_zero = Job::control_path(&dir, 10);
        fs::write(&p_zero, ipp_codec::encode(&bad_zero).unwrap()).unwrap();
        assert!(Job::load(&p_zero).is_err());

        let mut bad_mismatch = IppMessage::new(ipp_codec::ops::op::PRINT_JOB);
        bad_mismatch
            .group_mut(tags::JOB)
            .attributes
            .push(Attribute::new(
                "job-id",
                tags::INTEGER,
                vec![Value::Integer(99)],
            ));
        let p_mismatch = Job::control_path(&dir, 11);
        fs::write(&p_mismatch, ipp_codec::encode(&bad_mismatch).unwrap()).unwrap();
        assert!(Job::load(&p_mismatch).is_err());

        // Corrupt highest c00050 and orphaned d00060-001 must still advance next_id!
        fs::write(dir.join("c00050"), b"corrupt").unwrap();
        fs::write(dir.join("d00060-001"), b"orphan-data").unwrap();
        let loaded = Jobs::load_all(&dir);
        assert_eq!(loaded.next_id(), 61);

        // BUG-86: cache_is_fresh returns false when root is missing.
        let cache_file = dir.join("job.cache");
        fs::write(&cache_file, b"NextJobId 1\n").unwrap();
        assert!(!cache_is_fresh(&dir.join("nonexistent-root"), &cache_file));

        // BUG-87: i32::MAX wraps to 1 probing for an unused slot without overwriting.
        let mut wrap_jobs = Jobs::default();
        wrap_jobs
            .add(&dir, Job::new(i32::MAX, "p1", "alice"))
            .unwrap();
        wrap_jobs.add(&dir, Job::new(1, "p1", "bob")).unwrap();
        // next_id wrapped to 1, 1 is occupied -> alloc_id skips 1 and returns 2!
        let allocated = wrap_jobs.try_alloc_id().unwrap();
        assert_eq!(allocated, 2);
        assert!(wrap_jobs.get(i32::MAX).is_some());
        assert!(wrap_jobs.get(1).is_some());

        // BUG-116: Job::save deduplicates duplicate bookkeeping attributes in c<id>.
        let mut dup_job = Job::new(70, "p1", "alice");
        dup_job.attrs.push(Attribute::new(
            "job-state",
            tags::ENUM,
            vec![Value::Enum(3)],
        ));
        dup_job.attrs.push(Attribute::new(
            "job-state",
            tags::ENUM,
            vec![Value::Enum(4)],
        ));
        dup_job.attrs.push(Attribute::new(
            "job-id",
            tags::INTEGER,
            vec![Value::Integer(70)],
        ));
        dup_job.attrs.push(Attribute::new(
            "job-id",
            tags::INTEGER,
            vec![Value::Integer(999)],
        ));
        dup_job.save(&dir).unwrap();
        let raw = fs::read(Job::control_path(&dir, 70)).unwrap();
        let (msg, _) = ipp_codec::decode(&raw).unwrap();
        let id_count = msg
            .groups
            .iter()
            .flat_map(|g| &g.attributes)
            .filter(|a| a.name == "job-id")
            .count();
        let state_count = msg
            .groups
            .iter()
            .flat_map(|g| &g.attributes)
            .filter(|a| a.name == "job-state")
            .count();
        assert_eq!(id_count, 1);
        assert_eq!(state_count, 1);

        // BUG-119: Non-regular file (directory or FIFO) rejected without blocking.
        let sub_dir = dir.join("c00077");
        fs::create_dir(&sub_dir).unwrap();
        assert!(Job::load(&sub_dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decode_option_and_cache_escape_edge_cases() {
        assert_eq!(decode_option_pair("no_equals"), None);
        assert_eq!(decode_option_pair("trailing_slash\\"), None);
        assert_eq!(unesc_cache("abc\\"), "abc\\");
        assert_eq!(unesc_cache("a\\xb"), "axb");
        assert!(parse_control_filename("c").is_none());
        assert!(parse_control_filename("c0").is_none());
        assert!(parse_control_filename("d00001").is_none());
        assert_eq!(parse_control_filename("c00001"), Some(1));
        assert_eq!(parse_control_filename("c100000"), Some(100_000));
        assert!(parse_data_filename("d-001").is_none());
        assert!(parse_data_filename("d00001-").is_none());
        assert!(parse_data_filename("dabc-001").is_none());
        assert!(parse_data_filename("d00001-abc").is_none());
        assert!(parse_data_filename("d00000-001").is_none());
        assert_eq!(parse_data_filename("d00042-001"), Some(42));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn coverage_attrs_loading_cache_wrap_and_value_edge_cases() {
        let dir = temp_dir("cov-edge");
        let cache_dir = temp_dir("cov-edge-cache");
        let cache_path = cache_dir.join("job.cache");

        // 1. ensure_attrs_loaded: already loaded, merging in-memory overrides, NotFound, and non-NotFound error.
        let mut j = Job::new(1, "p1", "alice");
        j.attrs.push(Attribute::new(
            "custom-disk",
            tags::TEXT,
            vec![Value::Text(Text::from("from-disk"))],
        ));
        j.attrs.push(Attribute::new(
            "shared-attr",
            tags::TEXT,
            vec![Value::Text(Text::from("disk-ver"))],
        ));
        j.save(&dir).unwrap();
        // Already loaded -> early Ok(())
        j.ensure_attrs_loaded(&dir).unwrap();

        // Simulate cache-hydrated job with in-memory attr overriding shared-attr.
        j.attrs_loaded = false;
        j.attrs = vec![Attribute::new(
            "shared-attr",
            tags::TEXT,
            vec![Value::Text(Text::from("mem-ver"))],
        )];
        // Save while attrs_loaded == false merges disk attrs and preserves in-memory overrides.
        j.save(&dir).unwrap();
        let after_save = Job::load(&Job::control_path(&dir, 1)).unwrap();
        assert!(after_save.attrs.iter().any(|a| a.name == "custom-disk"));
        assert_eq!(
            after_save
                .attrs
                .iter()
                .find(|a| a.name == "shared-attr")
                .and_then(|a| a.values.first()),
            Some(&Value::Text(Text::from("mem-ver")))
        );

        // Now test Jobs::ensure_attrs_loaded (hit and miss) + merge in ensure_attrs_loaded.
        let mut table = Jobs::default();
        let mut hydrated = Job::new(1, "p1", "alice");
        hydrated.attrs_loaded = false;
        hydrated.attrs = vec![Attribute::new(
            "shared-attr",
            tags::TEXT,
            vec![Value::Text(Text::from("mem-ver-2"))],
        )];
        table.by_id.insert(1, hydrated);
        table.ensure_attrs_loaded(&dir, 1).unwrap();
        table.ensure_attrs_loaded(&dir, 9999).unwrap(); // missing id is Ok(())
        let merged = table.get(1).unwrap();
        assert!(merged.attrs_loaded);
        assert!(merged.attrs.iter().any(|a| a.name == "custom-disk"));

        // NotFound control file sets attrs_loaded = true cleanly.
        let mut missing_c = Job::new(2, "p1", "bob");
        missing_c.attrs_loaded = false;
        missing_c.ensure_attrs_loaded(&dir).unwrap();
        assert!(missing_c.attrs_loaded);

        // Corrupt control file returns non-NotFound error from ensure_attrs_loaded.
        fs::write(Job::control_path(&dir, 3), b"corrupt-ipp").unwrap();
        let mut corrupt_c = Job::new(3, "p1", "bob");
        corrupt_c.attrs_loaded = false;
        assert!(corrupt_c.ensure_attrs_loaded(&dir).is_err());

        // Removing a non-existent job id is a no-op.
        table.remove(&dir, 9999).unwrap();

        // 2. Job::load fallback to filename id when job-id attr absent, error when neither present,
        //    non-integer job-priority, malformed job-options, integer document-size, bad doc-num.
        let mut msg = IppMessage::new(ipp_codec::ops::op::PRINT_JOB);
        let g = msg.group_mut(tags::JOB);
        g.attributes.push(Attribute::new(
            "job-priority",
            tags::TEXT,
            vec![Value::Text(Text::from("not-an-int"))],
        ));
        g.attributes.push(Attribute::new(
            "job-options",
            tags::TEXT,
            vec![
                Value::Text(Text::from("no_equals_entry")),
                Value::Text(Text::from("k=v")),
            ],
        ));
        g.attributes.push(Attribute::new(
            "job-document-files",
            tags::MIMETYPE,
            vec![Value::MimeMediaType(Text::from("text/plain"))],
        ));
        g.attributes.push(Attribute::new(
            "job-document-numbers",
            tags::TEXT,
            vec![Value::Text(Text::from("bad-num"))],
        ));
        g.attributes.push(Attribute::new(
            "job-document-sizes",
            tags::INTEGER,
            vec![Value::Integer(4096)],
        ));
        let encoded = ipp_codec::encode(&msg).unwrap();
        let by_name = Job::control_path(&dir, 15);
        fs::write(&by_name, &encoded).unwrap();
        let loaded_by_name = Job::load(&by_name).unwrap();
        assert_eq!(loaded_by_name.id, 15);
        assert_eq!(loaded_by_name.priority, 50); // defaulted because Text is not Integer/Enum
        assert_eq!(
            loaded_by_name.options.get("k").map(String::as_str),
            Some("v")
        );
        assert_eq!(loaded_by_name.files.len(), 1);
        assert_eq!(loaded_by_name.files[0].num, 1);
        assert_eq!(loaded_by_name.files[0].size, 4096);

        // Neither job-id attr nor c<id> filename -> InvalidData error.
        let non_c_path = dir.join("arbitrary.ctrl");
        fs::write(&non_c_path, &encoded).unwrap();
        assert!(Job::load(&non_c_path).is_err());

        // 3. value_to_string across UriScheme, Charset, NaturalLanguage, and non-string Value.
        assert_eq!(
            value_to_string(&Value::UriScheme(Text::from("ipp"))),
            Some("ipp".to_string())
        );
        assert_eq!(
            value_to_string(&Value::Charset(Text::from("utf-8"))),
            Some("utf-8".to_string())
        );
        assert_eq!(
            value_to_string(&Value::NaturalLanguage(Text::from("en-us"))),
            Some("en-us".to_string())
        );
        assert_eq!(value_to_string(&Value::Boolean(true)), None);

        // 4. decode_cache with unknown directive, i32::MAX without NextJobId, and i32::MAX with occupied NextJobId.
        let cache_max_no_next = "<Job 2147483647>\nState 3\nUnknownFutureKey foo\n</Job>\n";
        let decoded_max = Jobs::decode_cache(
            io::Cursor::new(cache_max_no_next.as_bytes()),
            CrashRecoveryPolicy::Requeue,
        )
        .unwrap();
        assert_eq!(decoded_max.next_id(), 1);

        let cache_max_occupied =
            "NextJobId 1\n<Job 1>\nState 3\n</Job>\n<Job 2147483647>\nState 3\n</Job>\n";
        let decoded_max2 = Jobs::decode_cache(
            io::Cursor::new(cache_max_occupied.as_bytes()),
            CrashRecoveryPolicy::Requeue,
        )
        .unwrap();
        assert_eq!(decoded_max2.next_id(), 1);

        // 5. load_with_cache recovering a Processing job whose c<id> control file is missing on disk.
        let cache_only_root = temp_dir("cov-cache-only");
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut cache_jobs = Jobs::default();
        let mut proc_job = Job::new(55, "p1", "alice");
        proc_job.state = JobState::Processing;
        cache_jobs.by_id.insert(55, proc_job);
        cache_jobs.save_cache(&cache_path).unwrap();
        let recovered =
            Jobs::load_with_cache(&cache_only_root, &cache_path, CrashRecoveryPolicy::Requeue);
        assert_eq!(recovered.get(55).unwrap().state, JobState::Pending);
        assert!(Job::control_path(&cache_only_root, 55).exists());

        // 6. Non-UTF-8 filename in spool dir skipped cleanly by load_all (Unix).
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let bad_name = OsStr::from_bytes(b"c\xff\xfe");
            let _ = fs::write(cache_only_root.join(bad_name), b"x");
            let _ = Jobs::load_all(&cache_only_root);
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&cache_dir);
        let _ = fs::remove_dir_all(&cache_only_root);
    }
}
