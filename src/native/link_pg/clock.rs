//! The authorization clock: monotone, with an out-of-band ceiling file and a real-time startup hold.

use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use super::model::Ts;

/// Look-ahead persisted ahead of any `auth_now` the hub hands out.
pub(crate) const CEILING_LOOKAHEAD: Duration = Duration::from_secs(2);
/// A wall clock this far behind the anchor raises an alert.
pub(crate) const REGRESSION_ALERT: Duration = Duration::from_secs(1);

pub(crate) trait Clock: Send {
    fn wall(&self) -> Ts;
    /// Monotonic time since an arbitrary fixed origin.
    fn mono(&self) -> Duration;
}

pub(crate) struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub(crate) fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn wall(&self) -> Ts {
        let micros = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_micros().min(i64::MAX as u128) as i64);
        Ts(micros)
    }

    fn mono(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// Injectable wall and monotonic time. Clones share one timeline.
#[derive(Clone, Default)]
pub(crate) struct ManualClock(Arc<Mutex<(Ts, Duration)>>);

impl ManualClock {
    pub(crate) fn new(wall: Ts) -> Self {
        Self(Arc::new(Mutex::new((wall, Duration::ZERO))))
    }

    /// Time passes: both clocks advance.
    pub(crate) fn advance(&self, by: Duration) {
        let mut state = self.0.lock().unwrap();
        state.0 = state.0.plus(by);
        state.1 += by;
    }

    /// Step only the wall clock, as chrony or an operator would.
    pub(crate) fn step_wall(&self, to: Ts) {
        self.0.lock().unwrap().0 = to;
    }
}

impl Clock for ManualClock {
    fn wall(&self) -> Ts {
        self.0.lock().unwrap().0
    }

    fn mono(&self) -> Duration {
        self.0.lock().unwrap().1
    }
}

/// `auth_ceiling`: written beside the journal as temp file, fsync, rename.
pub(crate) struct CeilingFile {
    path: PathBuf,
}

impl CeilingFile {
    pub(crate) fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub(crate) fn load(&self) -> io::Result<Option<Ts>> {
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let micros = text
            .strip_prefix("d2link-auth-ceiling-v1 ")
            .and_then(|rest| rest.strip_suffix('\n'))
            .and_then(|digits| digits.parse::<i64>().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt authorization ceiling file",
                )
            })?;
        Ok(Some(Ts(micros)))
    }

    pub(crate) fn store(&self, ceiling: Ts) -> io::Result<()> {
        let mut temporary = self.path.clone().into_os_string();
        temporary.push(".tmp");
        let temporary = PathBuf::from(temporary);
        {
            let mut file = File::create(&temporary)?;
            writeln!(file, "d2link-auth-ceiling-v1 {}", ceiling.0)?;
            file.sync_all()?;
        }
        fs::rename(&temporary, &self.path)?;
        sync_parent(&self.path)
    }
}

pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    match parent {
        Some(dir) => File::open(dir)?.sync_all(),
        None => File::open(".")?.sync_all(),
    }
}

/// What the startup anchor was built from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Anchor {
    pub anchor: Ts,
    /// The wall clock is behind the anchor by more than `REGRESSION_ALERT`.
    pub regressed_by: Option<Duration>,
}

pub(crate) struct AuthClock {
    clock: Box<dyn Clock>,
    file: CeilingFile,
    anchor: Ts,
    started: Duration,
    persisted: Ts,
}

impl AuthClock {
    /// `anchor = GREATEST(meta.auth_watermark, file.auth_ceiling, clock_timestamp())`.
    pub(crate) fn start(
        clock: Box<dyn Clock>,
        file: CeilingFile,
        watermark: Ts,
    ) -> io::Result<(Self, Anchor)> {
        let wall = clock.wall();
        let persisted = file.load()?.unwrap_or(Ts::MIN);
        let anchor = watermark.max(persisted).max(wall);
        let regressed_by = (wall.0 < anchor.0.saturating_sub(REGRESSION_ALERT.as_micros() as i64))
            .then(|| Duration::from_micros((anchor.0 - wall.0) as u64));
        let started = clock.mono();
        let mut auth = Self {
            clock,
            file,
            anchor,
            started,
            persisted,
        };
        auth.now()?;
        Ok((
            auth,
            Anchor {
                anchor,
                regressed_by,
            },
        ))
    }

    /// The monotone authorization time.
    pub(crate) fn now(&mut self) -> io::Result<Ts> {
        let elapsed = self.clock.mono().saturating_sub(self.started);
        let now = self.anchor.plus(elapsed);
        if now > self.persisted {
            let ceiling = now.plus(CEILING_LOOKAHEAD);
            self.file.store(ceiling)?;
            self.persisted = ceiling;
        }
        Ok(now)
    }

    pub(crate) fn mono(&self) -> Duration {
        self.clock.mono()
    }

    pub(crate) fn wall(&self) -> Ts {
        self.clock.wall()
    }
}

/// In-process real-time hold on every start, independent of `auth_now` and wall-clock jumps.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StartupHold {
    end: Duration,
}

impl StartupHold {
    /// `hold_end = mono_now + max_ttl + margin`.
    pub(crate) fn begin(mono_now: Duration, max_ttl: Duration, margin: Duration) -> Self {
        Self {
            end: mono_now + max_ttl + margin,
        }
    }

    pub(crate) fn active(&self, mono_now: Duration) -> bool {
        mono_now < self.end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(dir: &Path, clock: &ManualClock, watermark: Ts) -> (AuthClock, Anchor) {
        AuthClock::start(
            Box::new(clock.clone()),
            CeilingFile::new(dir.join("auth_ceiling")),
            watermark,
        )
        .unwrap()
    }

    #[test]
    fn wall_steps_while_running_have_no_effect() {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(Ts(1_000_000_000));
        let (mut auth, anchor) = auth(dir.path(), &clock, Ts::MIN);
        assert_eq!(anchor.anchor, Ts(1_000_000_000));
        clock.advance(Duration::from_secs(5));
        let before = auth.now().unwrap();
        clock.step_wall(Ts(0));
        clock.advance(Duration::from_secs(1));
        assert_eq!(auth.now().unwrap(), before.plus(Duration::from_secs(1)));
        clock.step_wall(Ts(9_000_000_000_000));
        assert_eq!(auth.now().unwrap(), before.plus(Duration::from_secs(1)));
    }

    #[test]
    fn anchor_is_the_greatest_of_watermark_ceiling_and_wall_clock() {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(Ts(5_000_000));
        let (mut first, _) = auth(dir.path(), &clock, Ts::MIN);
        clock.advance(Duration::from_secs(100));
        let used = first.now().unwrap();
        drop(first);
        // The watermark transaction rolled back; the wall clock is 120 s behind.
        let behind = ManualClock::new(Ts(5_000_000).minus(Duration::from_secs(120)));
        let (_, anchor) = auth(dir.path(), &behind, Ts(1));
        assert!(anchor.anchor >= used);
        assert!(anchor.regressed_by.unwrap() >= Duration::from_secs(120));
        // A newer database watermark wins over the file.
        let ahead = ManualClock::new(Ts(1));
        let (_, anchor) = auth(dir.path(), &ahead, used.plus(Duration::from_secs(3600)));
        assert_eq!(anchor.anchor, used.plus(Duration::from_secs(3600)));
    }

    #[test]
    fn ceiling_leads_every_value_handed_out() {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(Ts(7_000_000));
        let (mut auth, _) = auth(dir.path(), &clock, Ts::MIN);
        let file = CeilingFile::new(dir.path().join("auth_ceiling"));
        for _ in 0..10 {
            clock.advance(Duration::from_millis(700));
            let now = auth.now().unwrap();
            assert!(file.load().unwrap().unwrap() >= now);
        }
    }

    #[test]
    fn corrupt_ceiling_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("auth_ceiling"), b"garbage").unwrap();
        let clock = ManualClock::new(Ts(1));
        assert!(
            AuthClock::start(
                Box::new(clock),
                CeilingFile::new(dir.path().join("auth_ceiling")),
                Ts::MIN
            )
            .is_err()
        );
    }

    #[test]
    fn startup_hold_is_real_time_only() {
        let hold = StartupHold::begin(
            Duration::from_secs(10),
            Duration::from_secs(30),
            Duration::from_secs(5),
        );
        assert!(hold.active(Duration::from_secs(10)));
        assert!(hold.active(Duration::from_secs(44)));
        assert!(!hold.active(Duration::from_secs(45)));
    }
}
